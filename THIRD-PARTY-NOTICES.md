# Third-party notices

Veer contains code that follows or was ported from other projects, and files of other projects. What comes from a project named here keeps the license and the copyright notice given here, whichever license you use Veer under; Veer's own work in the same files is under the license of Veer. The Rust crates Veer is built with are not part of its source and are not listed here: [`Cargo.lock`](https://github.com/Unicode01/veer/blob/main/Cargo.lock) names them, and each has a license of its own.

| Part of Veer | Project | License |
| --- | --- | --- |
| `crates/veer-gocompat/`; in `crates/veer-app/src/`: `gohttp/`, `plugin_package_cli/goarchive.rs`, `plugin_package_cli/keys.rs`, `api_validation/gosort.rs`, `plugin_control_client/url.rs`, `api_tls/x509.rs`, `worker/gonet.rs`; `crates/veer-store/src/goshim.rs`, `crates/veer-store/src/sql.rs`, `crates/veer-sys/src/cmdexec.rs`; functions elsewhere whose comments name one of the Go standard library | Go standard library | [BSD-3-Clause](#the-go-authors) |
| `crates/veer-unixcrypt/src/bcrypt.rs`, the filter assembler of `crates/veer-netservice/src/packet.rs`, small parts of `crates/veer/build.rs` | golang.org/x | [BSD-3-Clause](#the-go-authors) |
| `crates/veer-store/src/sqlite.rs`, parts of `crates/veer-store/src/sql.rs` | modernc.org/sqlite | [BSD-3-Clause](#bsd-3-clause) |
| `crates/veer-unixcrypt/src/yescrypt.rs` | yescrypt, reference implementation | [BSD-2-Clause](#yescrypt) |
| `crates/veer-ebpf/`, the feature probes in `crates/veer-sys/src/kernelcap/` | cilium/ebpf | [MIT](#mit) |
| `crates/veer-ebpf/src/elf.rs` (table of section names), `crates/veer-ebpf/src/btf_scan.rs` (compatible types) | libbpf, by way of cilium/ebpf | [BSD-2-Clause](#libbpf) |
| `crates/veer-app/src/plugin_compatibility/semver.rs` | Masterminds/semver | [MIT](#mit) |
| `crates/veer-app/src/plugin_repository_tuf/cjson.rs` | secure-systems-lab/go-securesystemslib | [MIT](#mit) |
| `crates/veer-app/src/plugin_repository_tuf.rs`, `crates/veer-app/src/plugin_repository_tuf/` | theupdateframework/go-tuf | [Apache-2.0](#apache-20) |
| `crates/veer-sys/src/netlink/`, `crates/veer-ebpf/src/netlink.rs` | vishvananda/netlink, vishvananda/netns | [Apache-2.0](#apache-20) |
| `crates/veer-app/src/plugin_schema.rs` (error texts) | santhosh-tekuri/jsonschema | [Apache-2.0](#apache-20) |
| `plugins/vpn_core/ui/qr.js` | QR Code generator library, Project Nayuki | [MIT](#mit) |
| `plugins/vpn_core/ui/qr.js` (scores of the masks) | segno | [BSD-3-Clause](#bsd-3-clause) |
| `third_party/aya-obj/` | aya-obj, with small patches | [MIT](#mit) or [Apache-2.0](#apache-20) |
| `third_party/boon/` | boon, with a small patch | [MIT](#mit) or [Apache-2.0](#apache-20) |
| `internal/app/web/fonts/` | IBM Plex | [OFL-1.1](LICENSES/OFL-1.1.txt) |

## The Go Authors

```text
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## BSD-3-Clause

- modernc.org/sqlite: Copyright (c) 2017 The Sqlite Authors. All rights reserved.
- segno: Copyright (c) 2016 - 2025, Lars Heuer. All rights reserved.

```text
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
this list of conditions and the following disclaimer in the documentation
and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its contributors
may be used to endorse or promote products derived from this software without
specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## libbpf

```text
Copyright (c) 2015 The Libbpf Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
```

## yescrypt

```text
Copyright 2009 Colin Percival
Copyright 2013-2018 Alexander Peslyak
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:
1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
SUCH DAMAGE.
```

## MIT

- cilium/ebpf: Copyright (c) 2017 Nathan Sweet; Copyright (c) 2018, 2019 Cloudflare; Copyright (c) 2019 Authors of Cilium
- Masterminds/semver: Copyright (C) 2014-2019, Matt Butcher and Matt Farina
- secure-systems-lab/go-securesystemslib: Copyright (c) 2021 NYU Secure Systems Lab
- QR Code generator library: Copyright (c) Project Nayuki
- aya-obj: Copyright (c) 2021 Alessandro Decina
- boon: Copyright 2023 Santhosh Kumar Tekuri

```text
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

## Apache-2.0

The text is in [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt). Veer's versions are changed: aya-obj and boon carry small patches, the others are rewritten in Rust.

- vishvananda/netlink, vishvananda/netns: Copyright 2014 Vishvananda Ishaya; Copyright 2014 Docker, Inc.
- santhosh-tekuri/jsonschema
- theupdateframework/go-tuf: Copyright 2024 The Update Framework Authors. Its NOTICE file:

```text
Copyright 2024 The Update Framework Authors

Apache 2.0 License
Copyright 2024 The Apache Software Foundation

This product includes software developed at
The Apache Software Foundation (/).

SPDX-License-Identifier: Apache-2.0
```
