# The Go black-box driver: what still needs it

Status 2026-12-25: **steps 1 and 2 are done, 15 of 34 tests stay.** CI still builds the integration tests of the last Go version (d136a63, `crates/veer-app/tests/gocompat/go_driver_build.sh`) and runs those 15 against the Rust daemon, as decided in [phase6.md](phase6.md) (1a). Each of them checks something no Rust test in CI checks. Steps 3 and 4 are about 4,000 lines, most of them traffic through a running daemon.

A change of the product that breaks a driver test moves that test to Rust. New behaviour gets Rust tests only.

## What only the driver checks in CI

The sizes are estimates of a port in lines of Rust, from reading.

**Core data plane** (profiles `core-dataplane-daemon` and `flow-churn`)

| Test | Only there | Lines |
|---|---|---|
| `TestEgressNATTCSubsetOverridesIntegration` | which of two overlapping NAT items a member uses, as items and ports come and go | 220 |
| `TestLoopbackAccessMatrix` | about 40 of 45 ways to reach a rule from the host, a guest or outside | 400 |
| `TestDaemonChurnSoak` | hot restarts of the built binary, API reads meanwhile, descriptors | 450 |

**Firewall** (`privileged-system`, `core-dataplane-daemon`)

| Test | Only there | Lines |
|---|---|---|
| `TestFirewallPluginLinuxIntegration` | rules saved over the API filter real traffic, also across a hot restart; bans, the drop log, the rollback of an unconfirmed apply | 300 |
| `TestFirewallSystemConnectionTracking` | tracking with real sockets behind the egress NAT, strict reverse path checks | 210 |
| `TestFirewallSystem*` (the other 5) | port forwards and the flow cache under the filter, the XDP engine giving an interface to a plugin and taking it back, detaching, failing open | 530 |
| `TestFirewallCoexistVPNCore` | a WireGuard exit through the filter | 150 |

**VPN** (`wireguard`, `scripts/verify-vpn-cores.sh`, `scripts/verify-kernel-module.sh`)

| Test | Only there | Lines |
|---|---|---|
| `TestVPNWireGuardLinuxIntegration` | every packet through `tunnel_adapter.o`; with the kernel module, a hot restart with a live stream | 650 |
| `TestVPNCoreLinuxIntegration` | traffic through a real sing-box and mihomo | 230 |
| `TestVPNMultiExitLinuxIntegration` | a fault of one exit neither cuts nor leaks into the others | 650 |
| `TestVPNChainedExitLinuxIntegration` | traffic through chained exits | 330 |

`TestVPNMultiExitTCAttachmentRollback` is the duplicate: it is ported and no longer called.

**Not in CI.** No workflow runs the profiles `stability` and `performance`: `TestDataplanePluginPipelineStability` (120), `TestDataplanePerfMatrix`, `TestFirewallPluginThroughput`, `TestFirewallPluginSYNFlood` and `TestFirewallPluginEstablishedFlood` are checks before a release, and `TestKernelFlowTablesAcrossInterfaceChurn` is an audit by hand. `scripts/router-bench` uses `TestDataplanePerfHelperProcess` as its generator of new connections.

## What moved

1. **The core tests without a daemon** (16 tests) are in `crates/veer-app/src/core_dataplane_traffic_root_tests.rs`: the runtime runs in the test itself, the traffic goes through real sockets in namespaces. They are part of `core_rust` in `scripts/verify-plugin-release.sh`, so CI also runs them on Ubuntu 22.04 and on ARM64, and four of them in the Alpine and Rocky guests, which need no driver any more.

   | Go | Rust (`core_dataplane_traffic_root_tests::`) |
   |---|---|
   | `TestXDPKernelIPv4FullNATIntegration`, `…TransparentCoexists` | `root_xdp_full_nat_and_transparent_forwards_side_by_side` |
   | `…ToggleDisableReenable…`, `…DeleteRecreate…` | `root_xdp_full_nat_stops_with_its_rule_and_returns_with_it` |
   | `TestXDPKernelIPv6Integration`, `TestTCKernelIPv6Integration` | `root_ipv6_forwards_carry_tcp_and_udp_on_both_engines` |
   | `TestTCKernelIPv6RangeIntegration` | `root_tc_ipv6_port_range_reaches_the_port_of_the_same_offset` |
   | `Test{TC,XDP}KernelTransparentRejectsACKOnlyNewSession` | `root_stray_acks_open_no_flow_on_either_engine` |
   | `TestTCKernelRuleMutationEstablishedTCPConnection` | `root_tc_connection_ends_with_its_rule_and_only_with_it` |
   | `TestTCKernelRuleMutationBridgeMemberChurn…` | `root_tc_connection_outlives_other_ports_of_its_bridge` |
   | `TestEgressNATTCIntegration`, `TestEgressNATKernelWildcardForwardCoexists` | `root_egress_nat_tc_translates_tcp_udp_and_icmp` |
   | `TestEgressNATXDPIntegration` | `root_egress_nat_xdp_translates_tcp_and_udp` |
   | `TestEgressNATUDPMappingRespectsNATType` | `root_egress_nat_udp_mapping_follows_the_nat_type` |
   | `TestEgressNATTCPathMTUAndFragments` | `root_egress_nat_tc_clients_learn_the_uplink_mtu` |

   The step from a saved rule to the runtime is not in them. The tests that stay go through it, and `crates/veer-app` has tests of its own for it.
2. **The PPPoE black box** (`plugins/pppoe_client/test-blackbox-linux.sh`), which starts the daemon with the plugins, took over three: its LAN client now gets its address from the running DHCPv4 server, with the DNS servers of the session (`TestPluginLANCore*`), and with `VEER_PPPOE_BLACKBOX_FIREWALL=1` the session runs through the firewall on the Ethernet port (`TestFirewallCoexistPPPoE`).

## What a port of the rest has to build first

1. **A launcher** of the real binary for tests that run as root: a work directory with the configuration and plugins, waiting for readiness and for a rule to run on an engine, a cold stop, a hot restart, a crash. `Install` in `crates/veer/tests/restore.rs` does the first part, as nobody and without a kernel engine. With an API client about 300 lines.
2. **VPN peers**: WireGuard, sing-box and mihomo servers in a namespace. About 200 lines.

## In what order

3. The launcher, then the firewall integration, the loopback matrix, the subset overrides and the churn soak.
4. The VPN tests.

The driver can go after step 4, and with it `setup-go` in the three jobs that still have it (`build`, `platform-runtime`, `optional-kernel-module`), the pinned Go version and the patch.

**Paused here (2026-12-25), on purpose.** Steps 3 and 4 add no coverage; they only take Go out of CI, and that comes with the last test, not on the way: each of the three jobs has a VPN or a daemon test and builds the driver until step 4 is through. Rewriting the checks a release rests on right before that release would trade tests that are known to find faults for new ones that are not.
