# veer-model

JSON data types of the Go daemon's small `internal/` packages, generated from
the Go source by `scripts/riir/typegen`. `internal/app`'s own types are
generated into `crates/veer-app/src/model.rs` (with their round-trip test in
`crates/veer-app/tests/model_roundtrip.rs` and fixtures in
`crates/veer-app/tests/fixtures/model`). The Go types are frozen since phase 6
(the Go sources left the tree): change these Rust types by hand, and their
fixtures with them. The steps below reproduce the Go baseline's output, for
example to check a hand edit against what Go encoded.

## Regenerate

The generators (`scripts/riir/typegen` here, `crates/veer-gocompat/tests/fixtures/gen` for
veer-gocompat) left the tree with the Go sources in phase 6 (docs/riir/phase6.md). The Go
types are the Go baseline's (d136a63, tag `riir-go-baseline`); the generators were never in
it, they are in this tree's history up to the commit that removed them. Regenerate in a copy
of the tree from before that commit, which has both:

```sh
rev=$(git log -1 --format=%H --diff-filter=D -- scripts/riir/typegen/main.go)^
mkdir -p <scratch>/tree && git archive "$rev" | tar -x -C <scratch>/tree
cd <scratch>/tree && go run ./scripts/riir/typegen -gotest <scratch>/gotest -rusttest crates/veer-model/tests/roundtrip.rs
```

and copy what it wrote (`crates/veer-model/src`, `crates/veer-model/tests/roundtrip.rs`,
`crates/veer-app/src/model.rs`, `crates/veer-app/tests/model_roundtrip.rs`) back here.

## Fixtures

`tests/fixtures/model` (here and in veer-app) holds, for every generated type, the JSON the Go type
produces for its zero value (`*.zero.json`) and for a value with every field
filled (`*.full.json`). `tests/roundtrip.rs` decodes each fixture into the
Rust type, encodes it again and requires the same bytes; for the zero
fixture it also requires `Default` to encode to the same bytes.

To regenerate the fixtures from the Go baseline:

1. Make a Go baseline tree with this checkout's eBPF objects
   (`sh crates/veer-app/tests/gocompat/go_source.sh <dir>`), copy
   `internal/app/pluginworker/` into it, and copy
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
