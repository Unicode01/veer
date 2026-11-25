# veer-model

JSON data types of the Go daemon's small `internal/` packages, generated from
the Go source by `scripts/riir/typegen`. `internal/app`'s own types are
generated into `crates/veer-app/src/model.rs` (with their round-trip test in
`crates/veer-app/tests/model_roundtrip.rs` and fixtures in
`crates/veer-app/tests/fixtures/model`). Do not edit generated files by hand;
regenerate instead.

## Regenerate

```sh
go run ./scripts/riir/typegen -gotest <scratch>/gotest -rusttest crates/veer-model/tests/roundtrip.rs
```

## Fixtures

`tests/fixtures/model` (here and in veer-app) holds, for every generated type, the JSON the Go type
produces for its zero value (`*.zero.json`) and for a value with every field
filled (`*.full.json`). `tests/roundtrip.rs` decodes each fixture into the
Rust type, encodes it again and requires the same bytes; for the zero
fixture it also requires `Default` to encode to the same bytes.

To rewrite the fixtures after the Go types change:

1. `git archive riir-go-baseline` into a scratch directory, copy
   `internal/app/ebpf/*.o` and `internal/app/pluginworker/` into it, and copy
   `<scratch>/gotest/internal/*` (the `zz_riir_model_fixture_test.go` files
   from `-gotest`) over its `internal/`.
2. Several types exist only in the Linux build, so cross-build the tests:
   `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o <pkg>.test ./internal/<pkg>`
   for app, kernelcap, managednet and netinfo.
3. Run each with `RIIR_MODEL_FIXTURES=<dir> ./<pkg>.test -test.run '^TestRIIRModelFixtures$'`
   on a Linux machine (no privileges needed); copy `app.*` from `<dir>` to
   `crates/veer-app/tests/fixtures/model` and the rest to
   `crates/veer-model/tests/fixtures/model`.

`app.PluginManifest` has its own JSON methods in Go; its impls are written by
hand where the plugin host is ported, and it has no fixture here.
