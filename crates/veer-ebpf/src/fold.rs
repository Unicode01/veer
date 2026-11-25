//! Load-time settings, ported from internal/app/kernel_load_settings_linux.go
//! and kernel_tc_clock_linux.go.
//!
//! Go rewrites cilium/ebpf's symbolic instructions before map relocation; we
//! rewrite the linked raw instructions after aya-obj relocated them, so a read
//! of the setting is a `ld_imm64` with src BPF_PSEUDO_MAP_VALUE, the `.rodata`
//! map fd in the first half and the setting's offset in the second.

use std::collections::HashSet;

use aya_obj::generated::bpf_insn;

/// The setting that turns traffic statistics on (forward-tc-bpf.c,
/// forward-xdp-bpf.c).
pub const TRAFFIC_STATS_VARIABLE: &str = "forward_load_traffic_stats";

const BPF_LD_IMM64: u8 = 0x18; // BPF_LD | BPF_IMM | BPF_DW
const BPF_LDX_MEM_W: u8 = 0x61; // BPF_LDX | BPF_MEM | BPF_W
const BPF_JA: u8 = 0x05; // BPF_JMP | BPF_JA | BPF_K
const BPF_MOV64_IMM: u8 = 0xb7; // BPF_ALU64 | BPF_MOV | BPF_K
const BPF_CALL: u8 = 0x85; // BPF_JMP | BPF_CALL | BPF_K
const BPF_PSEUDO_MAP_VALUE: u8 = 2;
const BPF_FUNC_KTIME_GET_NS: i32 = 5;
const BPF_FUNC_KTIME_GET_COARSE_NS: i32 = 160;

fn insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> bpf_insn {
    let mut ins: bpf_insn = unsafe { std::mem::zeroed() };
    ins.code = code;
    ins.set_dst_reg(dst);
    ins.set_src_reg(src);
    ins.off = off;
    ins.imm = imm;
    ins
}

/// The raw indices jumps land on: what Go's foldKernelLoadSettings collects
/// in `targets`. Calls and exits are not jumps; `gotol` (BPF_JMP32 | BPF_JA)
/// jumps by its immediate.
fn jump_targets(insns: &[bpf_insn]) -> HashSet<i64> {
    let mut targets = HashSet::new();
    let mut i = 0;
    while i < insns.len() {
        let ins = &insns[i];
        if ins.code == BPF_LD_IMM64 {
            i += 2;
            continue;
        }
        let class = ins.code & 0x07;
        if class == 0x05 || class == 0x06 {
            let op = ins.code & 0xf0;
            // BPF_CALL 0x80, BPF_EXIT 0x90.
            if op != 0x80 && op != 0x90 {
                let jump = if class == 0x06 && op == 0x00 { ins.imm as i64 } else { ins.off as i64 };
                targets.insert(i as i64 + 1 + jump);
            }
        }
        i += 1;
    }
    targets
}

/// Turns reads of a setting into its value, as foldKernelLoadSettings does:
/// a 32-bit load right after the 64-bit load of the setting's address folds
/// into the register that held the address (the pair becomes the value and
/// a jump to the next instruction) or, into another register, becomes a
/// move of the value. Loads that a jump lands on stay. Returns the number of
/// reads folded.
pub fn fold_setting(insns: &mut [bpf_insn], rodata_fd: i32, offset: u32, value: i64) -> usize {
    let targets = jump_targets(insns);
    let mut folded = 0;
    let mut i = 0;
    while i < insns.len() {
        if insns[i].code != BPF_LD_IMM64 {
            i += 1;
            continue;
        }
        let load_at = i + 2;
        let addr = insns[i];
        let matches = load_at < insns.len()
            && addr.src_reg() == BPF_PSEUDO_MAP_VALUE
            && addr.imm == rodata_fd
            && insns[i + 1].imm as u32 == offset;
        if matches {
            let load = insns[load_at];
            if load.code == BPF_LDX_MEM_W
                && load.src_reg() == addr.dst_reg()
                && load.off == 0
                && !targets.contains(&(load_at as i64))
            {
                if load.dst_reg() == addr.dst_reg() {
                    insns[i].set_src_reg(0);
                    insns[i].imm = value as i32;
                    insns[i + 1].imm = (value >> 32) as i32;
                    insns[load_at] = insn(BPF_JA, 0, 0, 0, 0);
                } else {
                    insns[load_at] = insn(BPF_MOV64_IMM, load.dst_reg(), 0, 0, value as i32);
                }
                folded += 1;
            }
        }
        i += 2;
    }
    folded
}

/// Switches every bpf_ktime_get_ns call to bpf_ktime_get_coarse_ns, as
/// useKernelCoarseClock does. Returns the number of calls changed.
pub fn use_coarse_clock(insns: &mut [bpf_insn]) -> usize {
    let mut changed = 0;
    let mut i = 0;
    while i < insns.len() {
        let ins = &mut insns[i];
        if ins.code == BPF_LD_IMM64 {
            i += 2;
            continue;
        }
        if ins.code == BPF_CALL && ins.src_reg() == 0 && ins.imm == BPF_FUNC_KTIME_GET_NS {
            ins.imm = BPF_FUNC_KTIME_GET_COARSE_NS;
            changed += 1;
        }
        i += 1;
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ld_map_value(dst: u8, fd: i32, offset: u32) -> [bpf_insn; 2] {
        [insn(BPF_LD_IMM64, dst, BPF_PSEUDO_MAP_VALUE, 0, fd), insn(0, 0, 0, 0, offset as i32)]
    }

    #[test]
    fn folds_into_the_address_register() {
        let [a, b] = ld_map_value(1, 7, 4);
        let mut insns = vec![a, b, insn(BPF_LDX_MEM_W, 1, 1, 0, 0), insn(0x95, 0, 0, 0, 0)];
        assert_eq!(fold_setting(&mut insns, 7, 4, 1), 1);
        assert_eq!((insns[0].src_reg(), insns[0].imm, insns[1].imm), (0, 1, 0));
        assert_eq!((insns[2].code, insns[2].off), (BPF_JA, 0));
    }

    #[test]
    fn folds_into_another_register() {
        let [a, b] = ld_map_value(1, 7, 4);
        let mut insns = vec![a, b, insn(BPF_LDX_MEM_W, 2, 1, 0, 0)];
        assert_eq!(fold_setting(&mut insns, 7, 4, 1), 1);
        assert_eq!(insns[0].src_reg(), BPF_PSEUDO_MAP_VALUE);
        assert_eq!((insns[2].code, insns[2].dst_reg(), insns[2].imm), (BPF_MOV64_IMM, 2, 1));
    }

    #[test]
    fn leaves_jump_targets_and_other_reads() {
        let [a, b] = ld_map_value(1, 7, 4);
        // A jump to the load (index 3) keeps it.
        let mut insns = vec![insn(0x05, 0, 0, 2, 0), a, b, insn(BPF_LDX_MEM_W, 1, 1, 0, 0)];
        assert_eq!(fold_setting(&mut insns, 7, 4, 1), 0);
        // Another offset, another map, or a load with an offset stays.
        let mut insns = vec![a, b, insn(BPF_LDX_MEM_W, 1, 1, 4, 0)];
        assert_eq!(fold_setting(&mut insns, 7, 4, 1), 0);
        assert_eq!(fold_setting(&mut insns, 7, 8, 1), 0);
        assert_eq!(fold_setting(&mut insns, 9, 4, 1), 0);
    }

    #[test]
    fn coarse_clock_rewrites_helper_calls_only() {
        let mut insns = vec![insn(BPF_CALL, 0, 0, 0, 5), insn(BPF_CALL, 0, 1, 0, 5), insn(BPF_CALL, 0, 0, 0, 6)];
        assert_eq!(use_coarse_clock(&mut insns), 1);
        assert_eq!((insns[0].imm, insns[1].imm, insns[2].imm), (160, 5, 6));
    }
}
