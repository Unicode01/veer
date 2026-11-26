# boon 0.6.1, vendored for the Veer Rust rewrite

Upstream: crates.io `boon` 0.6.1 (repository commit
9b7b7bffc2f4fd064baca141e3557849c88e0b4f), unpacked as published with its
`LICENSE-APACHE` and `LICENSE-MIT`.

crates/veer-app (plugin_schema.rs) validates plugin JSON Schemas with it in
place of the Go daemon's github.com/santhosh-tekuri/jsonschema/v6 (same
author, same validation model). The root `Cargo.toml` puts it in
`[patch.crates-io]` and excludes it from the workspace, so its tests and
dev-dependencies are not built. The change is marked `RIIR patch` in the
source:

1. **Exact `multipleOf`** (`src/validator.rs`). Upstream tests
   `(num / mul).fract() != 0.0` in f64, so 0.07 is not a multiple of 0.01
   and 1.1 is not one of 0.1. Go divides `big.Rat` values made from the JSON
   literals and accepts both; plugin schemas use `multipleOf` 0.01, 0.1 and
   0.5 for money, percentages and steps. Now each number is taken as the
   decimal that is its f64's shortest round-trip form (integers that fit
   i64/u64 as they are), both are scaled to the smaller exponent in i128 and
   the remainder is tested; on overflow the f64 test is used as before. boon
   has no hook for replacing a keyword's check, so the patch is in place.
   The error a failure produces (`ErrorKind::MultipleOf`) and the error tree
   are unchanged.
