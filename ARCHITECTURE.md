# AirGate Android Architecture

AirGate Android turns a rooted Android device into a programmable, ultra-low-power pocket router and network gateway. It shares the same platform-neutral Unix socket JSON-RPC 2.0 control contract (`docs/PROTOCOL.md`) as AirGate iOS while unlocking Linux-native capabilities unavailable on iOS: per-client policy routing (`ip rule` + `fwmark`), per-client QoS & weak-network simulation (`tc` HTB/`fq_codel`/`netem`), zero-copy kernel byte accounting, full SoftAP/Wi-Fi Direct control, and TCP BBR tuning.

## Design Pillars: Power & Memory First

| Metric | Target | Enforcement Mechanism |
|---|---|---|
| Daemon Idle RSS (`enabled=false` or hotspot off) | **1.5–2.5 MB** | Single-threaded C++17 native binary, zero JVM/ART/GC, zero background threads |
| Daemon Active Gateway RSS | **2.0–3.5 MB** | 100% packet forwarding, NAT, PBR, QoS, and byte counting stay in Linux kernel |
| Idle CPU / Wakeups | **0% / 0 wakeups/s** | Blocked in `epoll_wait(..., -1)` on Unix socket + `NETLINK_ROUTE` + `signalfd`; zero polling timers |
| Android App Background RAM | **0 MB** | App is a stateless UI client only; exits cleanly when closed; Quick Settings Tile uses one-shot IPC |
| WakeLocks | **Zero by default** | Doze-friendly; `wifi_keepalive` is strictly opt-in and auto-released on hotspot down or `PowerGuard` |

## File Map

| Path | Role | Scope |
|---|---|---|
| `ARCHITECTURE.md` | Module map, layer boundaries, low-energy & master-switch invariants | Project |
| `docs/ANDROID_DRIVER.md` | Linux/Android driver internals, netfilter/PBR/tc rules, wakeup & power audit | Android driver |
| `src/common/json.hpp` | Zero-dependency lightweight JSON value/parser/serializer (no heap bloat) | Shared |
| `src/common/log.hpp,.cpp` | Rolling file logger (256 KB cap, silent when disabled) | Shared |
| `src/common/config.hpp,.cpp` | Atomic JSON config read/write/merge, defaults, Android extensions (`pbr`, `qos`, `tuning`) | Shared |
| `src/common/ipv4_classifier.hpp,.cpp` | Offline bitwise IPv4 classifier (`Fake-IP`, `CGNAT`, `Link-Local`, `Private`, `Public`) | Shared |
| `src/daemon/event_loop.hpp,.cpp` | Single-threaded `epoll` (Linux) / `poll` (host) event loop with lazy `timerfd` | Daemon |
| `src/daemon/rpc_server.hpp,.cpp` | Unix domain socket NDJSON JSON-RPC 2.0 server, `SO_PEERCRED` auth, `events.subscribe` | Daemon |
| `src/daemon/net_driver.hpp` | Platform-neutral driver data types & interface (`NetInterface`, `ClientInfo`, `RouteEntry`, `ConntrackEntry`) | Daemon |
| `src/daemon/linux_netlink.hpp,.cpp` | Event-driven `NETLINK_ROUTE` monitor (link/addr/neighbor changes, zero polling) | Linux/Android |
| `src/daemon/linux_routing.hpp,.cpp` | `ip rule` / `ip route` Policy-Based Routing (multi-uplink, per-client PBR, VPN `tun0` sharing, USB WAN) | Linux/Android |
| `src/daemon/linux_firewall.hpp,.cpp` | `iptables`/`nftables` auto-detecting engine (dedicated `AIRGATE_*` chains, NAT, block, redirect, DNS hijack, DNAT, TTL fix, kernel byte counters) | Linux/Android |
| `src/daemon/linux_qos.hpp,.cpp` | Linux `tc` HTB + `fq_codel` per-client bandwidth limiter & `netem` weak-network simulator | Linux/Android |
| `src/daemon/linux_tuning.hpp,.cpp` | `/proc/sys/net/*` kernel tuning (`bbr`/`cubic`, `ip_forward`, `tcp_fastopen`, `tcp_ecn`, `rmem`/`wmem`) with dirty-tracked restore | Linux/Android |
| `src/daemon/linux_diagnostics.hpp,.cpp` | `SO_BINDTODEVICE` TCP probe, ICMP ping, Wake-on-LAN, `AF_PACKET` live/file pcap capture | Linux/Android |
| `src/daemon/linux_power_guard.hpp,.cpp` | Event-driven battery & thermal guard (auto-pauses heavy modules on low battery) | Linux/Android |
| `src/daemon/topology_builder.hpp,.cpp` | On-demand smart 3-tier topology snapshot & anomaly synthesizer (`network.topology`) | Daemon |
| `src/daemon/gateway_controller.hpp,.cpp` | Orchestrates master switch (`enabled`), dirty-tracked rollback, uplink resolution, and RPC handlers | Daemon |
| `src/daemon/main.cpp` | `airgated` entry point, daemon lifecycle, `SIGTERM`/`SIGINT` clean rollback | Daemon |
| `src/cli/airgatectl.cpp` | `iproute2`-style CLI (`status`, `uplink`, `clients`, `pbr`, `qos`, `tuning`, `topology`, `watch`, `--json`) | CLI |
| `module/` | Magisk / KernelSU / APatch systemless module (`module.prop`, `service.sh`, `customize.sh`, `uninstall.sh`, `sepolicy.rule`) | Deployment |
| `tests/test_core.cpp` | Host-runnable unit & integration tests (JSON, config, classifier, RPC server, topology) | Tests |

## Layer Boundaries

1. **Core Daemon (`airgated`)**: Runs as a single root native process launched by Magisk/KernelSU `service.sh` (or on-demand `su`). Owns all kernel netlink, routing, netfilter, `tc`, and sysctl state. Exposes a single Unix socket (`/data/adb/airgate/run/airgate.sock`).
2. **Clients (`airgatectl`, future AI Studio Android App, Quick Settings Tile, Axon)**: Pure stateless JSON-RPC 2.0 clients over the Unix socket. Never execute `iptables`, `ip rule`, or `tc` directly.
3. **Dirty-Tracked Rollback Invariant**: Every kernel mutation (`AIRGATE_*` firewall chains, `ip rule` priorities `10500–10999`, `ip route` tables `150–199`, `tc` qdiscs on downstream interfaces, modified `/proc/sys/net/*` keys) is isolated to AirGate-owned namespaces and tracked before modification. Setting `enabled: false`, calling `system.reset`, or sending `SIGTERM` cleanly restores only AirGate-owned mutations without disturbing Android `netd` or VPN apps.
