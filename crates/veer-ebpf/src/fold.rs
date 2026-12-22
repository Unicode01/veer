//! Load-time instruction rewrites, ported from
//! internal/app/kernel_load_settings_linux.go (foldKernelLoadSettings) and
//! kernel_tc_clock_linux.go (useKernelCoarseClock).
//!
//! They run on a [`CollectionSpec`](crate::spec::CollectionSpec)'s linked
//! programs before load, as in Go: a read of a setting is an `LD_IMM64`
//! with src `PSEUDO_MAP_VALUE`, the map placeholder of the setting's
//! section in the first slot's imm and the setting's offset in the second.

use crate::asm::{self, Instruction};

/// The setting that turns traffic statistics on (forward-tc-bpf.c,
/// forward-xdp-bpf.c): Go's kernelLoadTrafficStatsVariable.
pub const TRAFFIC_STATS_VARIABLE: &str = "forward_load_traffic_stats";

/// The setting that turns the terminal table on (forward-tc-bpf.c only):
/// per-device counters, rate limits and blocking (docs/DEVICES.md).
pub const TERMINALS_VARIABLE: &str = "forward_load_terminals";

/// The setting that paces the terminal table's rate limits (forward-tc-bpf.c
/// only, docs/DEVICES.md): a packet over a paced direction's rate gets its
/// departure time (bpf_skb_set_tstamp, Linux 5.18) instead of being dropped.
/// It takes effect only with [`TERMINALS_VARIABLE`] on.
pub const TERMINAL_PACING_VARIABLE: &str = "forward_load_terminal_pacing";

/// bpf_skb_set_tstamp, the helper [`TERMINAL_PACING_VARIABLE`] calls.
pub const FN_SKB_SET_TSTAMP: i32 = 192;

/// The setting that times the TCP handshakes of egress NAT connections
/// (forward-tc-bpf.c only, tcp_latency_v4).
pub const TCP_LATENCY_VARIABLE: &str = "forward_load_tcp_latency";

/// The setting that lets the TC programs ask the optional kernel module for
/// the member port and VLAN tag of next hops behind bridges (forward-tc-bpf.c
/// only, docs/KERNEL.md). Off, the kfunc call is never verified and is
/// loaded as the poison helper call, so the programs hold no reference to
/// the module.
pub const BRIDGE_KFUNC_VARIABLE: &str = "forward_load_bridge_kfunc";

/// The kfunc [`BRIDGE_KFUNC_VARIABLE`] guards.
pub const BRIDGE_KFUNC: &str = "veer_bridge_path_v1";

/// cilium's kfuncCallPoisonBase: the helper a missing weak kfunc becomes,
/// and a kfunc call a setting turns off
/// ([`crate::spec::CollectionSpec::poison_kfunc`]).
pub const KFUNC_CALL_POISON: i32 = 0xdedc0de;

/// The load-time settings of the TC and XDP objects. The XDP object has no
/// terminal table, no handshake times and no bridge path kfunc, so everything
/// but `traffic_stats` must stay off for it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LoadSettings {
    pub traffic_stats: bool,
    pub terminals: bool,
    pub terminal_pacing: bool,
    pub tcp_latency: bool,
    pub bridge_kfunc: bool,
}

impl LoadSettings {
    /// Traffic statistics as given, everything else off.
    pub fn traffic_stats(enabled: bool) -> LoadSettings {
        LoadSettings { traffic_stats: enabled, ..Default::default() }
    }
}

/// kernelLoadSettingsTag: names the load-time settings for the hot restart
/// object hash, so a change of any of them reloads the programs.
pub fn load_settings_tag(settings: LoadSettings) -> String {
    format!(
        "{TRAFFIC_STATS_VARIABLE}={},{TERMINALS_VARIABLE}={},{TERMINAL_PACING_VARIABLE}={},{TCP_LATENCY_VARIABLE}={},{BRIDGE_KFUNC_VARIABLE}={}",
        settings.traffic_stats as u8, settings.terminals as u8, settings.terminal_pacing as u8, settings.tcp_latency as u8, settings.bridge_kfunc as u8
    )
}

/// Turns reads of a setting into its value, as foldKernelLoadSettings does
/// for one program: a 32-bit load right after the 64-bit load of the
/// setting's address folds into the register that held the address (the
/// pair becomes the value and a jump to the next instruction) or, into
/// another register, becomes a move of the value. Loads that a jump lands
/// on stay. `map_ref` is the section's map placeholder. Returns the number
/// of reads folded.
pub fn fold_setting(insns: &mut [Instruction], map_ref: i32, offset: u32, value: i64) -> usize {
    let targets = asm::jump_targets(insns);
    let mut folded = 0;
    let mut i = 0;
    while i < insns.len() {
        if !insns[i].is_ld_imm64() {
            i += 1;
            continue;
        }
        let load_at = i + 2;
        let addr = insns[i];
        let matches = load_at < insns.len()
            && addr.src() == asm::PSEUDO_MAP_VALUE
            && addr.imm == map_ref
            && insns[i + 1].imm as u32 == offset;
        if matches {
            let load = insns[load_at];
            if load.code == asm::OP_LDX_MEM_W
                && load.src() == addr.dst()
                && load.off == 0
                && !targets.contains(&(load_at as i64))
            {
                if load.dst() == addr.dst() {
                    insns[i].set_src(0);
                    insns[i].imm = value as i32;
                    insns[i + 1].imm = (value >> 32) as i32;
                    insns[load_at] = Instruction::ja(0);
                } else {
                    insns[load_at] = Instruction::mov64_imm(load.dst(), value as i32);
                }
                folded += 1;
            }
        }
        i += 2;
    }
    folded
}

/// Switches every bpf_ktime_get_ns call to bpf_ktime_get_coarse_ns, as
/// useKernelCoarseClock does for one program. Returns the number of calls
/// changed.
pub fn use_coarse_clock(insns: &mut [Instruction]) -> usize {
    replace_helper(insns, asm::FN_KTIME_GET_NS, asm::FN_KTIME_GET_COARSE_NS)
}

/// Turns the marked calls of [`asm::KTIME_GET_NS_PRECISE`] into
/// bpf_ktime_get_ns calls; the last rewrite before a program is loaded.
/// Returns the number of calls changed.
pub fn resolve_precise_clock(insns: &mut [Instruction]) -> usize {
    replace_helper(insns, asm::KTIME_GET_NS_PRECISE, asm::FN_KTIME_GET_NS)
}

fn replace_helper(insns: &mut [Instruction], from: i32, to: i32) -> usize {
    let mut changed = 0;
    let mut i = 0;
    while i < insns.len() {
        let ins = &mut insns[i];
        if ins.is_ld_imm64() {
            i += 2;
            continue;
        }
        if ins.is_builtin_call() && ins.imm == from {
            ins.imm = to;
            changed += 1;
        }
        i += 1;
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asm::{OP_LDX_MEM_W, OP_LD_IMM64, PSEUDO_MAP_VALUE};

    fn ld_map_value(dst: u8, map_ref: i32, offset: u32) -> [Instruction; 2] {
        [Instruction::new(OP_LD_IMM64, dst, PSEUDO_MAP_VALUE, 0, map_ref), Instruction::new(0, 0, 0, 0, offset as i32)]
    }

    #[test]
    fn folds_into_the_address_register() {
        let [a, b] = ld_map_value(1, 7, 4);
        let mut insns = vec![a, b, Instruction::new(OP_LDX_MEM_W, 1, 1, 0, 0), Instruction::exit()];
        assert_eq!(fold_setting(&mut insns, 7, 4, 1), 1);
        assert_eq!((insns[0].src(), insns[0].imm, insns[1].imm), (0, 1, 0));
        assert_eq!((insns[2].code, insns[2].off), (asm::OP_JA, 0));
    }

    #[test]
    fn folds_into_another_register() {
        let [a, b] = ld_map_value(1, 7, 4);
        let mut insns = vec![a, b, Instruction::new(OP_LDX_MEM_W, 2, 1, 0, 0)];
        assert_eq!(fold_setting(&mut insns, 7, 4, 1), 1);
        assert_eq!(insns[0].src(), PSEUDO_MAP_VALUE);
        assert_eq!((insns[2].code, insns[2].dst(), insns[2].imm), (asm::OP_MOV64_IMM, 2, 1));
    }

    #[test]
    fn leaves_jump_targets_and_other_reads() {
        let [a, b] = ld_map_value(1, 7, 4);
        // A jump to the load (index 3) keeps it.
        let mut insns = vec![Instruction::ja(2), a, b, Instruction::new(OP_LDX_MEM_W, 1, 1, 0, 0)];
        assert_eq!(fold_setting(&mut insns, 7, 4, 1), 0);
        // Another offset, another map, or a load with an offset stays.
        let mut insns = vec![a, b, Instruction::new(OP_LDX_MEM_W, 1, 1, 4, 0)];
        assert_eq!(fold_setting(&mut insns, 7, 4, 1), 0);
        assert_eq!(fold_setting(&mut insns, 7, 8, 1), 0);
        assert_eq!(fold_setting(&mut insns, 9, 4, 1), 0);
    }

    #[test]
    fn coarse_clock_rewrites_helper_calls_only() {
        let mut insns = vec![Instruction::call(5), Instruction::new(asm::OP_CALL, 0, 1, 0, 5), Instruction::call(6)];
        assert_eq!(use_coarse_clock(&mut insns), 1);
        assert_eq!((insns[0].imm, insns[1].imm, insns[2].imm), (160, 5, 6));
    }

    #[test]
    fn precise_clock_calls_keep_their_helper() {
        let mut insns = vec![Instruction::call(5), Instruction::call(asm::KTIME_GET_NS_PRECISE)];
        assert_eq!(use_coarse_clock(&mut insns), 1);
        assert_eq!(resolve_precise_clock(&mut insns), 1);
        assert_eq!((insns[0].imm, insns[1].imm), (160, 5));
    }

    #[test]
    fn settings_tag() {
        assert_eq!(
            load_settings_tag(LoadSettings::traffic_stats(true)),
            "forward_load_traffic_stats=1,forward_load_terminals=0,forward_load_terminal_pacing=0,forward_load_tcp_latency=0,forward_load_bridge_kfunc=0"
        );
        assert_eq!(
            load_settings_tag(LoadSettings::default()),
            "forward_load_traffic_stats=0,forward_load_terminals=0,forward_load_terminal_pacing=0,forward_load_tcp_latency=0,forward_load_bridge_kfunc=0"
        );
        assert_eq!(
            load_settings_tag(LoadSettings { traffic_stats: false, terminals: true, terminal_pacing: false, tcp_latency: false, bridge_kfunc: true }),
            "forward_load_traffic_stats=0,forward_load_terminals=1,forward_load_terminal_pacing=0,forward_load_tcp_latency=0,forward_load_bridge_kfunc=1"
        );
        assert_eq!(
            load_settings_tag(LoadSettings { traffic_stats: false, terminals: true, terminal_pacing: true, tcp_latency: true, bridge_kfunc: false }),
            "forward_load_traffic_stats=0,forward_load_terminals=1,forward_load_terminal_pacing=1,forward_load_tcp_latency=1,forward_load_bridge_kfunc=0"
        );
    }
}
