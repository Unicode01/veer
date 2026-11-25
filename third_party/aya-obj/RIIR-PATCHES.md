# aya-obj 0.2.1, vendored for the Veer Rust rewrite

Upstream: crates.io `aya-obj` 0.2.1 (aya repository commit
c6a34cade195d682e1eece5b71e3ab48e48f3cda, `aya-obj/`), unpacked as published.
The license files are the aya repository's `LICENSE-APACHE` and
`LICENSE-MIT` (the published crate does not ship them; aya 0.13.1 does).

It is a path dependency of `crates/veer-ebpf` and excluded from the
workspace (root `Cargo.toml`), so `cargo test --workspace` does not build its
tests (they need the `rbpf` and `assert_matches` dev-dependencies). Every
change is marked `RIIR patch` in the source; the diff against upstream is
about 130 changed lines:

1. **Section names** (`src/obj.rs`). cilium/ebpf accepts section names
   aya-obj refuses, and refusing one fails the whole object:
   - `xdp/<anything>` (e.g. `xdp/veer_plugin_dispatch`, `xdp/veer/firewall`)
     parses as a device XDP program (`XdpAttachType::Interface`);
   - `tc` and `tc/<name>` parse as `SchedClassifier`, like `classifier`;
   - any other unknown executable section becomes the new
     `ProgramSection::Unknown` instead of an error (cilium leaves the program
     type unset and fails only when that program is loaded). veer-ebpf takes
     program types from its port of cilium's section table, never from
     `ProgramSection`.
2. **Extern kfunc calls** (`src/relocation.rs`, `FunctionLinker::relocate`).
   A call whose relocation targets an undefined symbol (a `__ksym` /
   `.ksyms` extern) is not a BPF-to-BPF call: it is marked
   `BPF_PSEUDO_KFUNC_CALL` with the ELF symbol index in `imm`, and not
   linked. Before, the linker took it for a local call and failed (or
   panicked on `section_index.unwrap()`). veer-ebpf resolves the kfunc's BTF
   ID against vmlinux and module BTF at load time, like cilium's
   fixupKfuncs.
3. **BTF of extern kfuncs** (`src/btf/btf.rs`, `fixup_and_sanitize`), as
   libbpf does before loading object BTF: an extern `FUNC` gets static
   linkage (the kernel accepts only static and global), and the `.ksyms`
   `DATASEC` (FUNCs where the kernel wants VARs, no ELF section to size it)
   becomes an anonymous `STRUCT` of `int` members; the `int` is added before
   the type list is taken.
4. **Errors instead of panics** (`src/relocation.rs`, `src/btf/btf.rs`):
   the `todo!()` on an unexpected relocation symbol kind and the
   `section_index.unwrap()` in the linker return the new
   `RelocationError::UnsupportedRelocation`; a map value relocation on the
   last instruction (`instructions[ins_index + 1]`) returns
   `InvalidRelocationOffset`; a bad type ID in the DATASEC-to-STRUCT
   sanitizer returns its `BtfError` instead of `unwrap()`.
5. **Line info count** (`src/relocation.rs`, `link_func_and_line_info`):
   `line_info.num_info` counted func info records; it counts line info
   records now (veer-ebpf passes the record vectors' lengths, so this only
   matters to other users of the field).
6. **Windows host build** (`src/generated/mod.rs`): `overflowing_literals`
   is allowed in the generated Linux bindings, which use `c_ulong` (32 bits
   on Windows). crates.io builds cap lints; a path dependency does not.

Upstream candidates: 1 (accept `xdp/<name>` and `tc`), 2 and 3 (extern
kfuncs), 4 and 5 (bug fixes).
