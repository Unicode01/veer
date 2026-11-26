# Brief for an internal/app porting group

The coordinator starts each group's agent with this text plus the group id.

---

You are porting one group of the Go daemon of Veer (a Linux eBPF router) to
Rust. Repo: C:\Users\Administrator\Desktop\Unicode\veer, branch `riir`
(checked out; do not switch). Windows host, Git Bash.

Your group: **<GROUP ID>** in docs/riir/batches.md — port exactly the Go files
listed there for it, into `crates/veer-app/src/` (one module per Go file or
tight file family, named after the Go file), with their `_test.go` tests.

Read first, in this order, and follow them:
1. docs/riir/CONVENTIONS.md (rules: Go is the spec, error/log texts verbatim,
   gocompat for JSON/time/log, generated types, platform gating, tests,
   differential tests against Go, test box rules, git rules, block rule,
   report format). Your CARGO_TARGET_DIR is the absolute `/d/DevCache/cargo-target/veer-riir`
   (D: drive; keep build output and scratch copies off C:).
2. docs/riir/batches.md (who owns which file; cross-group rules: call later
   groups' functions by their snake_case Go names and stub them in your own
   `mod pending` with `RIIR-NEEDS` when they do not exist yet).
3. The contract inventory for your area in docs/riir/ (dataplane.md,
   plugins.md, netservices.md, api.md, storage.md, config-cli.md).
4. docs/riir/lower-crates-api.md: the finished lower crates and their APIs
   (call them; their calls into netlink, the store and commands block).
5. What already exists in crates/veer-app/src (some helpers of your files may
   have been ported early by group 3a — extend those modules, do not
   duplicate them) and in the lower crates you depend on (veer-gocompat,
   veer-sys, veer-store, veer-ebpf, veer-netservice, veer-managednet,
   veer-model). Their APIs are what you build on; if one lacks something,
   note `RIIR-NEEDS` instead of editing that crate.

Work in small steps: port a file, build (`cargo build -p veer-app`), port its
tests, run them, then the next file. Keep `riir_test -p veer-app` green for
the parts that already passed. Prefer a differential test against Go
(CONVENTIONS.md §5) for anything with many inputs or exact output bytes.
Linux-only tests that need root run on the test box under the flock.

Do not edit files outside your group's modules except `crates/veer-app/src/lib.rs`
(add your `pub mod` lines), `crates/veer-app/Cargo.toml` (add a dependency
you need, with a comment), the stubs and placeholders marked
`RIIR-NEEDS(<your group>)` in other modules (replace them with your real
items, see batches.md) and `PmState`/`ProcessManager` in procmgr.rs when a
placeholder type there is yours. Do not commit.

Final reply: the report format in CONVENTIONS.md §9.
