//! Port of scripts/kfuncs-test-loader (Go): the plugin loader of the
//! optional kernel module's packet checks (scripts/verify-kfuncs-packets.py,
//! run by scripts/verify-kernel-module.sh).
//!
//!   veer-kfuncs-test-loader CONFIG.json
//!
//! CONFIG names an eBPF object, one of its programs and one of its maps:
//!
//!   {"Object": "pppoe_tunnel.o", "Program": "tc_tunnel", "Map": "pppoe_tunnel_config",
//!    "Interfaces": ["wan0"], "EgressInterfaces": ["local0"],
//!    "Entries": [{"Key": "00000000", "Value": "<hex>"}],
//!    "TailCalls": [{"Map": "test_chain", "Index": 0, "Program": "tc_tunnel"}],
//!    "TCX": false}
//!
//! The loader loads the object (memlock limit removed), writes the hex
//! entries into the map, fills the program arrays named in TailCalls (so a
//! test program can tail-call another the way the Veer core reaches
//! plugins), and attaches the program to every interface: at TC ingress, or
//! egress for the EgressInterfaces, through a clsact qdisc and a
//! direct-action cls_bpf filter at priority 10 ("veer-kfunc-test"), or
//! through tcx links with "TCX": true, as the Veer core does on Linux 6.6+.
//! Then it prints READY and holds everything until SIGTERM or SIGINT, when
//! it deletes its filters (tcx links go with their descriptors) and exits.
//! Field names match case-insensitively and unknown fields are ignored, as
//! Go's encoding/json decoded them. Errors go to stderr with exit status 1.

// The configuration parsing is only called by the Linux loader; it builds
// and is tested on every host.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::process::ExitCode;

use serde_json::Value;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: veer-kfuncs-test-loader CONFIG.json");
        return ExitCode::FAILURE;
    }
    match run(&args[1]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run(_config: &str) -> Result<(), String> {
    Err("veer-kfuncs-test-loader runs on Linux only".into())
}

#[cfg(target_os = "linux")]
fn run(config: &str) -> Result<(), String> {
    linux::run(config)
}

/// Go `settings`.
#[derive(Debug, Default)]
struct Settings {
    object: String,
    program: String,
    map: String,
    interfaces: Vec<String>,
    egress_interfaces: Vec<String>,
    entries: Vec<(String, String)>,
    tcx: bool,
    tail_calls: Vec<(String, String, u32)>,
}

/// Go encoding/json's field match: the exact name first, then any key
/// that equals it ignoring case.
fn field<'a>(object: &'a serde_json::Map<String, Value>, name: &str) -> Option<&'a Value> {
    object.get(name).or_else(|| object.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value))
}

fn string(object: &serde_json::Map<String, Value>, name: &str) -> Result<String, String> {
    match field(object, name) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(other) => Err(format!("json: cannot unmarshal {other} into field {name} of type string")),
    }
}

fn strings(object: &serde_json::Map<String, Value>, name: &str) -> Result<Vec<String>, String> {
    match field(object, name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_string).ok_or_else(|| format!("json: cannot unmarshal {item} into field {name} of type string")))
            .collect(),
        Some(other) => Err(format!("json: cannot unmarshal {other} into field {name} of type []string")),
    }
}

fn objects<'a>(object: &'a serde_json::Map<String, Value>, name: &str) -> Result<Vec<&'a serde_json::Map<String, Value>>, String> {
    match field(object, name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_object().ok_or_else(|| format!("json: cannot unmarshal {item} into an element of field {name}")))
            .collect(),
        Some(other) => Err(format!("json: cannot unmarshal {other} into field {name}")),
    }
}

fn parse(data: &[u8]) -> Result<Settings, String> {
    let value: Value = serde_json::from_slice(data).map_err(|err| err.to_string())?;
    let object = value.as_object().ok_or("json: the configuration is not an object")?;
    let mut settings = Settings {
        object: string(object, "Object")?,
        program: string(object, "Program")?,
        map: string(object, "Map")?,
        interfaces: strings(object, "Interfaces")?,
        egress_interfaces: strings(object, "EgressInterfaces")?,
        ..Settings::default()
    };
    for entry in objects(object, "Entries")? {
        settings.entries.push((string(entry, "Key")?, string(entry, "Value")?));
    }
    settings.tcx = match field(object, "TCX") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(other) => return Err(format!("json: cannot unmarshal {other} into field TCX of type bool")),
    };
    for call in objects(object, "TailCalls")? {
        let index = match field(call, "Index") {
            None | Some(Value::Null) => 0,
            Some(value) => value
                .as_u64()
                .and_then(|index| u32::try_from(index).ok())
                .ok_or_else(|| format!("json: cannot unmarshal {value} into field Index of type uint32"))?,
        };
        settings.tail_calls.push((string(call, "Map")?, string(call, "Program")?, index));
    }
    Ok(settings)
}

/// Go `hex.DecodeString`.
fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let digit = |byte: u8| (byte as char).to_digit(16).ok_or_else(|| format!("encoding/hex: invalid byte: U+{byte:04X}"));
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("encoding/hex: odd length hex string".into());
    }
    bytes.chunks(2).map(|pair| Ok((digit(pair[0])? << 4 | digit(pair[1])?) as u8)).collect()
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Write;

    use veer_ebpf::collection::Collection;
    use veer_ebpf::error::Error;
    use veer_ebpf::link::{self, Link, TcxOptions};
    use veer_ebpf::netlink::{self, BpfFilter, Qdisc};
    use veer_ebpf::spec::CollectionSpec;
    use veer_ebpf::AttachType;

    use super::{decode_hex, parse};

    /// The error as Go's `%+v` printed it: a verifier rejection with its log.
    fn describe(err: Error) -> String {
        let mut text = err.to_string();
        if let Some(verifier) = err.verifier() {
            for line in &verifier.log {
                text.push('\n');
                text.push_str(line);
            }
        }
        text
    }

    /// Blocks SIGTERM and SIGINT for the process (before anything is
    /// attached, so an early signal waits for the cleanup) and returns the
    /// set for [`wait_for_signal`].
    fn block_signals() -> Result<libc::sigset_t, String> {
        // SAFETY: sigset_t is plain data that sigemptyset initialises.
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        // SAFETY: `set` is a valid sigset_t owned by this frame.
        unsafe {
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGTERM);
            libc::sigaddset(&mut set, libc::SIGINT);
        }
        // SAFETY: `set` is initialised; the old mask is not needed.
        let code = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
        if code != 0 {
            return Err(format!("block signals: {}", std::io::Error::from_raw_os_error(code)));
        }
        Ok(set)
    }

    /// Go's `signal.Notify(ch, SIGTERM, SIGINT); <-ch`.
    fn wait_for_signal(set: &libc::sigset_t) {
        let mut signal: libc::c_int = 0;
        // SAFETY: `set` holds the blocked signals and `signal` is a valid
        // out pointer; sigwait only returns an error for an invalid set.
        while unsafe { libc::sigwait(set, &mut signal) } != 0 {}
    }

    pub fn run(config: &str) -> Result<(), String> {
        let data = std::fs::read(config).map_err(|err| format!("open {config}: {err}"))?;
        let c = parse(&data)?;
        let signals = block_signals()?;
        let _ = veer_ebpf::features::remove_memlock();
        let spec = CollectionSpec::from_file(&c.object).map_err(describe)?;
        let coll = Collection::new(&spec).map_err(describe)?;
        let (Some(program), Some(map)) = (coll.program(&c.program), coll.map(&c.map)) else {
            return Err("program or map missing from object".into());
        };
        for (key, value) in &c.entries {
            map.put_raw(&decode_hex(key)?, &decode_hex(value)?).map_err(describe)?;
        }
        for (map_name, program_name, index) in &c.tail_calls {
            let (Some(array), Some(target)) = (coll.map(map_name), coll.program(program_name)) else {
                return Err(format!("tail call map {map_name:?} or program {program_name:?} missing from object"));
            };
            array.put_fd(*index, target.fd()).map_err(describe)?;
        }
        let mut links: Vec<Link> = Vec::new();
        let mut filters: Vec<BpfFilter> = Vec::new();
        let result = (|| -> Result<(), String> {
            for name in c.interfaces.iter().chain(&c.egress_interfaces) {
                let ifindex = netlink::ifindex(name).map_err(|err| format!("Link not found: {name}: {err}"))?;
                let egress = c.egress_interfaces.contains(name);
                if c.tcx {
                    let attach = if egress { AttachType::TCX_EGRESS } else { AttachType::TCX_INGRESS };
                    let link = link::attach_tcx(&TcxOptions { interface: ifindex, program, attach, anchor: None, expected_revision: 0 }).map_err(describe)?;
                    links.push(link);
                    continue;
                }
                netlink::qdisc_replace(&Qdisc::clsact(ifindex)).map_err(describe)?;
                let filter = BpfFilter {
                    link_index: ifindex,
                    parent: if egress { netlink::HANDLE_MIN_EGRESS } else { netlink::HANDLE_MIN_INGRESS },
                    priority: 10,
                    protocol: netlink::ETH_P_ALL,
                    fd: program.fd(),
                    name: "veer-kfunc-test".into(),
                    direct_action: true,
                    ..BpfFilter::default()
                };
                netlink::filter_replace(&filter).map_err(describe)?;
                filters.push(BpfFilter { fd: -1, ..filter });
            }
            println!("READY");
            let _ = std::io::stdout().flush();
            wait_for_signal(&signals);
            Ok(())
        })();
        // Go's defers: the filters are deleted and the links closed, the
        // last first, then the collection.
        for filter in filters.iter().rev() {
            let _ = netlink::filter_del(filter);
        }
        while let Some(link) = links.pop() {
            drop(link);
        }
        drop(coll);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_follows_go_encoding_json() {
        let settings = parse(
            br#"{"object":"o.o","Program":"p","MAP":"m","Interfaces":["a"],"EgressInterfaces":["b"],
                "Entries":[{"Key":"00","value":"ff"}],"TailCalls":[{"Map":"t","Index":3,"Program":"q"}],"TCX":true,"Other":1}"#,
        )
        .unwrap();
        assert_eq!((settings.object.as_str(), settings.program.as_str(), settings.map.as_str()), ("o.o", "p", "m"));
        assert_eq!((settings.interfaces, settings.egress_interfaces), (vec!["a".to_string()], vec!["b".to_string()]));
        assert_eq!(settings.entries, vec![("00".to_string(), "ff".to_string())]);
        assert_eq!(settings.tail_calls, vec![("t".to_string(), "q".to_string(), 3)]);
        assert!(settings.tcx);
        assert!(parse(br#"{"TCX":"yes"}"#).is_err());
        assert!(parse(br#"{"TailCalls":[{"Index":-1}]}"#).is_err());
        assert_eq!(decode_hex("00ff10").unwrap(), vec![0, 255, 16]);
        assert!(decode_hex("0").is_err() && decode_hex("zz").is_err());
    }
}
