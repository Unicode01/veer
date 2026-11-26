# Lower crates: what the internal/app porters call

All lower crates are finished and committed on branch `riir` (phase 2). Use
them; do not port their Go packages again. Calls marked **blocking** must run
on `spawn_blocking` (or a thread that owns the work) from async code.

## veer-gocompat — Go standard-library behaviour at the contracts

- `json`: `go_json_struct!` (with `extra { }` for fields encoding/json
  ignores), `marshal`/`unmarshal`/`unmarshal_as`, `GoValue`, `Number`,
  `RawJson`, `GoSlice`/`GoMap` (nil vs empty), Decoder `token`/`more`/
  `buffered`. Floats format like Go (ties to even).
- `time`: `GoTime`, `GoDuration` (RFC3339/RFC3339Nano, Go's ParseError text,
  local zone via TZif).
- `log`: `printf!`, `print!`, `println!`, `fatal*`, `set_output` (tests).
- `flag`: Go's `flag.FlagSet` with ContinueOnError (`FlagSet::new`, `bool`/
  `string` with defaults, `var` with a custom `Value`, `parse(args, output)`
  → `ParseError::{Help, Invalid}`, `get_bool`/`get_string`/`value::<T>`,
  `visit`, `args`/`arg`/`narg`, `print_defaults`, `set_usage`). Every CLI
  uses it; do not write another flag parser.
- `os`: `PathError`/`LinkError`/`SyscallError` (Go's texts; `PathError::
  is_not_exist`), `path_error(op, path, &io::Error)`, `io_text` (the text
  Go prints for an OS error: Go's errno table on Linux), `create_temp`/
  `mkdir_temp` (Go patterns with `*`), `mkdir_all`. `syscall::errno_text`
  is Go's errno table. Use these for every `os` error text; do not copy
  them.
- `filepath`: path/filepath with Unix rules (`clean` = `path.Clean`,
  `join`, `split`, `dir`, `base`, `ext`, `is_abs`, `abs`, `match_pattern`,
  `glob`).
- `fmt::quote`/`quote_rune` (`%q`), `strconv` (parse/format with `NumError`),
  `strings::{to_lower, equal_fold}`, `hash` (FNV-1a 32/64, fmix64),
  `hostvalue`.

## veer-model and veer-app's model.rs — generated JSON types

`scripts/riir/typegen` generates every JSON type of internal/app into
`crates/veer-app/src/model.rs` (inherent methods go next to them in
veer-app) and kernelcap/managednet/netinfo types into veer-model. Do not
hand-write them.

## veer-store — internal/store (blocking)

`init_db(path) -> Db`; `Db` is a pool like database/sql (`begin()` →
`Tx`, rollback on drop, `commit()`); every `db_*.go` function exists with
its Go name in snake_case taking `&dyn RuleStore` (Db or Tx). Schema,
indexes and migration logs are Go's; a write can wait up to the 5 s busy
timeout.

## veer-sys — system packages

- `netlink` (**blocking**): vishvananda/netlink as Veer uses it; package
  functions keep Go's names in snake_case (`link_by_name`, `link_add`,
  `link_set_up`/`mtu`/`master`/`no_master`/`hardware_addr`, `addr_*`,
  `route_*` incl. `list_filtered`/`get_with_options`, `rule_*`, `neigh_*`,
  `genl_family_get`, `link_set_xdp_fd_with_flags`, `veth_peer_index`,
  `bridge_set_vlan_filtering` — sends only the VLAN option). Every function
  has a `Handle` method; `Handle::new_at(&ns)` works in another namespace.
  `Default` = Go zero value; `LinkAttrs::new()`/`Rule::new()` = Go's
  `NewLinkAttrs()`/`NewRule()`. Errors: `errno_is(&err, libc::EEXIST)`,
  `is_dump_interrupted`, `is_link_not_found`.
  Subscriptions: `subscribe::{link,addr,route,neigh}_subscribe_with_options
  (tokio_mpsc_sender, SubscribeOptions)` run a reader thread; drop/close
  stops it; ENOBUFS closes the channel ("Receive failed: no buffer space
  available"). `open_netlink_groups` gives a raw group socket. `netns::*`
  act on the calling thread.
- `nlretry` (**blocking**): `link_list`, `link_by_name`, `route_list(_filtered)`,
  `neigh_list`, `neigh_proxy_list`, `rule_list`, `addr_list` (strict per-link
  dump with fallback), `addrs_by_link_index`, `do_retry`.
- `socketio`: `Dialer`, `configure_outbound_tcp_dialer`, `dial_outbound_udp`,
  `control_bind_to_device`, `control_transparent`,
  `enable_udp_reply_packet_info` → `ReplySocketInfo` (keep it, pass it to
  `read/write_udp_with_reply_info`), `reply_key`.
- `ipcsec` (control socket + SO_PEERCRED check), `procrun`
  (`set_sys_proc_attr`), `hotrestart::should_preserve_on_close`, `ipcmd`
  (**blocking**), `tproxysetup` (**blocking**), `netutil`, `goip` (Go net.IP
  semantics on `IpAddr`, `IpNet`; `parse_mac` is `net.ParseMAC`,
  `hardware_addr_string` is `HardwareAddr.String()`), `netinfo`, `kernelcap` (capacity
  arithmetic, detection, xdp_native).
- `cmdexec` (**blocking**): Go `exec.Command(..).CombinedOutput()` as
  `combined_output(name, args) -> CommandResult { output, error }` (Go's
  error texts: "exit status N", "signal: killed", "fork/exec ...") and
  `exec.LookPath` as `look_path`. Use it instead of copying it.

## veer-ebpf — loader (cilium/ebpf names → Rust)

- Spec: `CollectionSpec::from_bytes`/`from_file`; fields `maps`, `programs`,
  `variables`; `MapSpec{map_type, key_size, value_size, max_entries, flags,
  pinning, contents}.compatible(&MapDescriptor)`; `ProgramSpec`; Veer steps
  `set_kernel_load_settings(bool)` (fold count), `use_coarse_clock()`,
  `localize_context_functions()`, `max_entries_mut`.
- Collection: `Collection::new`/`new_with_options(&spec, &CollectionOptions{
  programs: ProgramOptions{..}, map_replacements})`;
  `CollectionOptions::kernel(repl)` = kernelCollectionOptions; `.maps`,
  `.programs`, `require_map`, `take_map`/`take_program`.
- Map: `Map::new`/`from_id`/`from_fd`/`load_pinned`; typed (`Pod`, `pod!`
  macro rejects hidden padding) `lookup`/`update(UpdateFlags)`/`put`/
  `delete`/`next_key`/`lookup_and_delete`; raw and per-CPU variants;
  `iterate()`; `batch_lookup(&mut MapBatchCursor, ..)`; `pin`/`unpin`/
  `freeze`/`info()`/`id()`/`try_clone`.
- Program: `Program::new(&ProgramSpec::new(..))`, `from_id`/`from_fd`/
  `load_pinned`, `info()` (tag, ids, verified insns), `test`, `run`,
  `verifier_log`.
- Links: `link::attach_tcx(&TcxOptions{interface, program, attach,
  anchor})`, `Link::{update, pin, load_pinned, detach, info}`,
  `link::query_programs`, `link::attach_netfilter`.
- Netlink: `qdisc_replace/del/list` (`Qdisc::clsact`), `filter_replace/add/
  del/list` with `BpfFilter`, `xdp_replace(ifindex, new, expected, flags)`,
  `link_xdp`.
- `ringbuf::Reader`, `features::{have_map_type, have_program_type,
  have_program_helper, remove_memlock, possible_cpu}`.
- Already ported from internal/app (call, don't port): load-setting folds
  and tag, coarse clock, hot-restart paths/env/metadata/state builders/
  replacement comparison/pins (`hotrestart::*`), preserved-map lists and
  `kernelTCMapLayoutRules`, `layout_copy::LayoutCopy`, `chains::{
  configure_tc, configure_xdp}`, `kernelCollectionLoadError`,
  `logKernelVerifierDetails`.
- Errors: `is_key_not_exist()`, `is_key_exist()`, `is_not_supported()`,
  `is_iteration_aborted()`, `is_hot_restart_incompatible()`, `verifier()`,
  `raw_os_error()`, `error::find` inside anyhow chains.

## veer-netservice, veer-managednet, veer-unixcrypt

- netservice: DHCPv4 (`DHCPv4Manager::{ensure, delete, snapshot}`), DHCPv6,
  RA, IPv6 manager/runtime, interface events; one OS thread per service.
- managednet: all of internal/managednet (runtime, plans, allocator,
  reservations, persist bridge, PVE, repair).
- unixcrypt: `verify`/hash for yescrypt, SHA-crypt, MD5-crypt, bcrypt.
