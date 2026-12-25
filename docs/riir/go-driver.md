# The Go black-box driver: what still needs it

Status 2026-12-25: **it stays.** CI still builds the integration tests of the last Go version (d136a63, `crates/veer-app/tests/gocompat/go_driver_build.sh`) and runs them against the Rust daemon, as decided in [phase6.md](phase6.md) (1a). Its tests were compared with the Rust tests and the scripts CI runs, by reading both sides. CI runs 34 of them, and each checks something no Rust test in CI checks. A port is 5,000 to 7,000 lines, most of them traffic through a running daemon.

A change of the product that breaks a driver test moves that test to Rust. New behaviour gets Rust tests only.

## What only the driver checks in CI

The sizes are estimates of a port in lines of Rust, from reading.

**Core data plane** (profiles `core-dataplane-daemon`, `flow-churn`, `privileged-plugins`; five of them also in the Alpine and Rocky guests)

| Test | Only there | Lines |
|---|---|---|
| `TestXDPKernelIPv4FullNAT*` (4), `TestXDPKernelIPv6Integration`, `TestEgressNATXDPIntegration` | packets through the XDP engine: full NAT, egress NAT, UDP, IPv6. In Rust one transparent TCP forward runs on it | 350 |
| `TestTCKernelTransparentRejectsACKOnlyNewSession`, `TestXDPKernelTransparent…` | stray ACKs cannot fill the flow table | 130 |
| `TestTCKernelRuleMutation*` (2) | connections are cut when their rule goes, and live on when a guest starts on the same bridge | 370 |
| `TestEgressNATUDPMappingRespectsNATType` | full cone keeps one external port toward all peers, symmetric does not | 60 |
| `TestEgressNATTCPathMTUAndFragments` | a TCP upload across a smaller uplink MTU, the MTU the client learns | 110 |
| `TestEgressNATTCSubsetOverridesIntegration` | which of two overlapping NAT items a member uses, as items and ports come and go | 220 |
| `TestEgressNATTCIntegration`, `TestEgressNATKernelWildcardForwardCoexists` | ICMP with the translated source; a forward on 0.0.0.0 beside a NAT | 110 |
| `TestTCKernelIPv6*` (2) | IPv6 UDP and a kernel port range between real sockets | 80 |
| `TestLoopbackAccessMatrix` | about 40 of 45 ways to reach a rule from the host, a guest or outside | 400 |
| `TestPluginLANCore*` (2) | a DHCPv4 lease from the running daemon | 150 |
| `TestDaemonChurnSoak` | hot restarts of the built binary, API reads meanwhile, descriptors | 450 |

**Firewall** (`privileged-system`, `core-dataplane-daemon`)

| Test | Only there | Lines |
|---|---|---|
| `TestFirewallPluginLinuxIntegration` | rules saved over the API filter real traffic, also across a hot restart; bans, the drop log, the rollback of an unconfirmed apply | 300 |
| `TestFirewallSystemConnectionTracking` | tracking with real sockets behind the egress NAT, strict reverse path checks | 210 |
| `TestFirewallSystem*` (the other 5) | port forwards and the flow cache under the filter, the XDP engine giving an interface to a plugin and taking it back, detaching, failing open | 530 |
| `TestFirewallCoexist*` (2) | PPPoE and a WireGuard exit through the filter | 280 |

**VPN** (`wireguard`, `scripts/verify-vpn-cores.sh`, `scripts/verify-kernel-module.sh`)

| Test | Only there | Lines |
|---|---|---|
| `TestVPNWireGuardLinuxIntegration` | every packet through `tunnel_adapter.o`; with the kernel module, a hot restart with a live stream | 650 |
| `TestVPNCoreLinuxIntegration` | traffic through a real sing-box and mihomo | 230 |
| `TestVPNMultiExitLinuxIntegration` | a fault of one exit neither cuts nor leaks into the others | 650 |
| `TestVPNChainedExitLinuxIntegration` | traffic through chained exits | 330 |

`TestVPNMultiExitTCAttachmentRollback` is the duplicate: it is ported and no longer called.

**Not in CI.** No workflow runs the profiles `stability` and `performance`: `TestDataplanePluginPipelineStability` (120), `TestDataplanePerfMatrix`, `TestFirewallPluginThroughput`, `TestFirewallPluginSYNFlood` and `TestFirewallPluginEstablishedFlood` are checks before a release, and `TestKernelFlowTablesAcrossInterfaceChurn` is an audit by hand. `scripts/router-bench` uses `TestDataplanePerfHelperProcess` as its generator of new connections.

## What a port has to build first

1. **A launcher** of the real binary for tests that run as root: a work directory with the configuration and plugins, waiting for readiness and for a rule to run on an engine, a cold stop, a hot restart, a crash. `Install` in `crates/veer/tests/restore.rs` does the first part, as nobody and without a kernel engine. With an API client about 300 lines.
2. **Traffic** beside what `core_dataplane_test_support.rs` and `dataplane_perf_test_support.rs` have: UDP and IPv6 probes for the XDP topology, ICMP with the source the peer saw, raw ACKs, a routed child interface. About 150 lines.
3. **VPN peers**: WireGuard, sing-box and mihomo servers in a namespace. About 200 lines.

## In what order

1. The core tests without a daemon, in process: XDP, ACK guard, NAT type, path MTU, IPv6, rule mutation. About 900 lines. They have to join `core_rust` in `scripts/verify-plugin-release.sh` and `scripts/verify-vm-guest.sh`, or the older kernels and ARM64 lose them.
2. The DHCPv4 lease and the firewall in the PPPoE black box (`plugins/pppoe_client/test-blackbox-linux.sh`), which starts a real daemon already.
3. The launcher, then the firewall integration, the loopback matrix, the subset overrides and the churn soak.
4. The VPN tests.

The driver can go after step 4, and with it `setup-go` in four jobs, the pinned Go version and the patch. Before that nothing is gained by a partial port: every job that has one driver test left still builds it.
