//! Raw eBPF instructions (cilium/ebpf's `asm` package, as much as Veer uses).
//!
//! cilium keeps a 64-bit immediate load as one `asm.Instruction`; here
//! instructions are the kernel's 8-byte `struct bpf_insn` slots, so an
//! `LD_IMM64` is two slots (the second holds the upper 32 bits). In a
//! [`ProgramSpec`](crate::spec::ProgramSpec) a map reference is an
//! `LD_IMM64` with src `PSEUDO_MAP_FD` or `PSEUDO_MAP_VALUE` whose imm is a
//! placeholder resolved by [`ProgramSpec::map_reference`]
//! (cilium's `ins.Reference()`).

use crate::pod::Pod;

/// Instruction classes.
pub const CLASS_LD: u8 = 0x00;
pub const CLASS_LDX: u8 = 0x01;
pub const CLASS_ST: u8 = 0x02;
pub const CLASS_STX: u8 = 0x03;
pub const CLASS_ALU: u8 = 0x04;
pub const CLASS_JMP: u8 = 0x05;
pub const CLASS_JMP32: u8 = 0x06;
pub const CLASS_ALU64: u8 = 0x07;

/// Opcodes Veer's rewrites use.
pub const OP_LD_IMM64: u8 = 0x18; // BPF_LD | BPF_IMM | BPF_DW
pub const OP_LDX_MEM_W: u8 = 0x61; // BPF_LDX | BPF_MEM | BPF_W
pub const OP_JA: u8 = 0x05; // BPF_JMP | BPF_JA | BPF_K
pub const OP_MOV64_IMM: u8 = 0xb7; // BPF_ALU64 | BPF_MOV | BPF_K
pub const OP_CALL: u8 = 0x85; // BPF_JMP | BPF_CALL | BPF_K
pub const OP_EXIT: u8 = 0x95; // BPF_JMP | BPF_EXIT

/// Pseudo source registers.
pub const PSEUDO_MAP_FD: u8 = 1;
pub const PSEUDO_MAP_VALUE: u8 = 2;
pub const PSEUDO_CALL: u8 = 1;
pub const PSEUDO_KFUNC_CALL: u8 = 2;
pub const PSEUDO_FUNC: u8 = 4;

/// Helper function IDs (asm.BuiltinFunc) Veer refers to.
pub const FN_KTIME_GET_NS: i32 = 5;
pub const FN_KTIME_GET_COARSE_NS: i32 = 160;
/// What the programs call where the coarse clock is too coarse
/// (forward_ktime_get_ns_precise in forward-tc-bpf.c): not a helper, but the
/// mark of a bpf_ktime_get_ns call that [`crate::fold::use_coarse_clock`]
/// leaves alone. Loading a collection turns it into that call.
pub const KTIME_GET_NS_PRECISE: i32 = 0x7eec105;

/// One `struct bpf_insn`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Instruction {
    pub code: u8,
    /// dst_reg in the low nibble, src_reg in the high nibble.
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

// SAFETY: repr(C), 8 bytes, no padding.
unsafe impl Pod for Instruction {}

impl Instruction {
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Instruction {
        Instruction { code, regs: (src << 4) | (dst & 0x0f), off, imm }
    }

    pub fn dst(&self) -> u8 {
        self.regs & 0x0f
    }

    pub fn src(&self) -> u8 {
        self.regs >> 4
    }

    pub fn set_dst(&mut self, reg: u8) {
        self.regs = (self.regs & 0xf0) | (reg & 0x0f);
    }

    pub fn set_src(&mut self, reg: u8) {
        self.regs = (self.regs & 0x0f) | (reg << 4);
    }

    pub fn class(&self) -> u8 {
        self.code & 0x07
    }

    /// The first slot of a 64-bit immediate load (two slots).
    pub fn is_ld_imm64(&self) -> bool {
        self.code == OP_LD_IMM64
    }

    /// Instruction.IsLoadFromMap: an `LD_IMM64` of a map fd or a map value.
    pub fn is_load_from_map(&self) -> bool {
        self.is_ld_imm64() && (self.src() == PSEUDO_MAP_FD || self.src() == PSEUDO_MAP_VALUE)
    }

    /// Instruction.IsBuiltinCall: a helper call.
    pub fn is_builtin_call(&self) -> bool {
        self.code == OP_CALL && self.src() == 0
    }

    /// Instruction.IsFunctionCall: a BPF-to-BPF call.
    pub fn is_function_call(&self) -> bool {
        self.code == OP_CALL && self.src() == PSEUDO_CALL
    }

    /// Instruction.IsKfuncCall.
    pub fn is_kfunc_call(&self) -> bool {
        self.code == OP_CALL && self.src() == PSEUDO_KFUNC_CALL
    }

    /// A jump of class JMP or JMP32 other than call and exit.
    pub fn is_jump(&self) -> bool {
        let class = self.class();
        let op = self.code & 0xf0;
        (class == CLASS_JMP || class == CLASS_JMP32) && op != 0x80 && op != 0x90
    }

    /// asm.Mov.Imm(dst, imm).
    pub const fn mov64_imm(dst: u8, imm: i32) -> Instruction {
        Instruction::new(OP_MOV64_IMM, dst, 0, 0, imm)
    }

    /// asm.Return().
    pub const fn exit() -> Instruction {
        Instruction::new(OP_EXIT, 0, 0, 0, 0)
    }

    /// asm.FnXxx.Call().
    pub const fn call(helper: i32) -> Instruction {
        Instruction::new(OP_CALL, 0, 0, 0, helper)
    }

    /// asm.Ja with offset 0 (the folded read's second slot).
    pub const fn ja(off: i16) -> Instruction {
        Instruction::new(OP_JA, 0, 0, off, 0)
    }
}

/// The raw indices jumps land on (what Go's foldKernelLoadSettings collects
/// in `targets`). Calls and exits are not jumps; `gotol` (JMP32 | JA) jumps
/// by its immediate.
pub fn jump_targets(insns: &[Instruction]) -> std::collections::HashSet<i64> {
    let mut targets = std::collections::HashSet::new();
    let mut i = 0;
    while i < insns.len() {
        let ins = &insns[i];
        if ins.is_ld_imm64() {
            i += 2;
            continue;
        }
        if ins.is_jump() {
            let jump = if ins.class() == CLASS_JMP32 && ins.code & 0xf0 == 0x00 { ins.imm as i64 } else { ins.off as i64 };
            targets.insert(i as i64 + 1 + jump);
        }
        i += 1;
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_pack_like_bpf_insn() {
        let mut ins = Instruction::new(OP_LD_IMM64, 3, PSEUDO_MAP_VALUE, 0, 7);
        assert_eq!(ins.regs, 0x23);
        assert!(ins.is_load_from_map());
        ins.set_src(0);
        assert!(!ins.is_load_from_map());
        assert_eq!(ins.dst(), 3);
        assert_eq!(std::mem::size_of::<Instruction>(), 8);
        assert!(Instruction::call(5).is_builtin_call());
        assert!(!Instruction::exit().is_jump());
        assert!(Instruction::ja(0).is_jump());
    }
}
