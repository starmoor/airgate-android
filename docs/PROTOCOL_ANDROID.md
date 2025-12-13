# AirGate Android Control Protocol (JSON-RPC 2.0)

> This document is the single API contract between the native `airgated` daemon and any frontend (future AI Studio Android App, Quick Settings Tile, `airgatectl`, or external orchestrators like Axon).

## Transport & Framing

- **Unix Domain Socket**: `/data/adb/airgate/run/airgate.sock` (`AF_UNIX`, `SOCK_STREAM`, mode `0660`).
- **Framing**: Newline-delimited JSON (NDJSON) — one JSON-RPC 2.0 object per line (`\n`).
- **UI Architecture Note**: Frontend apps MUST NOT hold a background service or WakeLock. Connect on foreground resume, subscribe to `events.subscribe` for live pushes, and disconnect on `onStop()`.

## Method Catalog (40+ RPCs)

### 1. System & Config
| Method | Params | Returns |
|---|---|---|
| `system.ping` | `{}` | `{ pong, version, platform: "android", pid, uptime_sec, rss_kb }` |
| `system.reset` | `{}` | Rolls back all AirGate kernel mutations and resets config to defaults |
| `gateway.status` | `{}` | `{ enabled, hotspot_active, bridge_interface, bridge_ipv4, uplink_mode, resolved_uplink, effective_uplink, clients_count, pbr_active_rules, qos_active_rules, capture_active, rss_kb }` |
| `config.get` | `{}` | Full JSON configuration object |
| `config.set` | Partial config object | Atomic merge + live reconcile + `config.changed` broadcast |
| `events.subscribe` | `{}` | Keeps socket open and streams NDJSON notifications (`config.changed`, `hotspot.changed`, `clients.block`, `capture.*`, `dns_snoop.query`, `tls_snoop.hello`, `power.guard_triggered`, `system.reset`) |

### 2. Network, Topology & Clients
| Method | Params | Returns |
|---|---|---|
| `network.interfaces` | `{}` | `{ interfaces: [{ name, kind, up, running, ipv4, ipv6, mac, mtu, rx_bytes, tx_bytes }] }` |
| `network.topology` | `{}` | 3-tier UI graph `{ scenario, uplink, gateway: { active_services }, clients, nodes[], edges[], anomalies[] }` |
| `clients.list` | `{}` | `{ interface, clients: [{ ip, mac, iface, alias, reachable, blocked, pbr_uplink, rx_bytes, tx_bytes }] }` |
| `clients.block` / `clients.unblock` | `{ ip }` | `{ blocked_ips: [...] }` |
| `clients.rename` | `{ mac, alias }` | `{ aliases: {...} }` |

### 3. Android-Native PBR & QoS (Beyond iOS)
| Method | Params | Returns |
|---|---|---|
| `pbr.set` | `{ enabled: true, rules: [{ client_ip, uplink }] }` | Per-client `ip rule` policy routing config |
| `pbr.clear` | `{}` | Removes all per-client PBR rules & flushes tables `151..199` |
| `qos.set` | `{ enabled: true, fq_codel: true, rules: [{ client_ip, down_kbps, delay_ms, jitter_ms, loss_pct }] }` | Per-client `tc` HTB + `fq_codel` + `netem` weak-network config |
| `qos.clear` | `{}` | Removes AirGate `tc` root qdisc cleanly |

### 4. Traffic Interception, Kernel Tuning & Conntrack
| Method | Params | Returns |
|---|---|---|
| `redirect.set` / `redirect.clear` | `{ rules: [{ client_ip, proto, dst_ports, target_host, target_port }] }` | Transparent MITM DNAT rules |
| `dns_override.set` / `dns_override.clear` | `{ server, port }` | Transparent UDP/TCP 53 DNAT |
| `forward.set` / `forward.clear` | `{ rules: [{ in_iface, proto, listen_port, target_ip, target_port }] }` | Static DNAT port forwards |
| `gateway.tuning` / `gateway.set_tuning` | `{ tcp_cc: "bbr"\|"cubic", ttl_fix: 0\|65, tcp_mss_clamp, tcp_ecn, tcp_fastopen, rmem_max, wmem_max }` | Live `/proc/sys/net/*` snapshot & dirty-tracked rollback |
| `conntrack.states` (alias `pf.states`) | `{ ip?, proto?, limit? }` | `{ count, states: [{ proto, state, src_ip, src_port, dst_ip, dst_port, orig_bytes, reply_bytes }] }` |

### 5. LAN Gateway Services (Opt-In)
| Method | Params | Returns |
|---|---|---|
| `local_dns.status` / `local_dns.set` | `{ enabled, domain, listen_port, upstream }` | Local `.lan` DNS resolver status & counters |
| `local_dns.host_set` / `local_dns.host_delete` | `{ host, ip }` | Static `.lan` host entry management |
| `mdns.status` / `mdns.set` | `{ enabled }` | UDP `224.0.0.251:5353` mDNS reflector with 500ms loop dedup |
| `natpmp.status` / `natpmp.set` / `natpmp.clear` | `{ enabled }` | RFC 6886 NAT-PMP UDP `:5351` dynamic port-mapping leases |
| `bridge.info` / `bridge.attach_usb` | `{ bridge?, interface, attached }` | Linux bridge FDB table & USB Ethernet L2 bridge attach/detach |

### 6. RF Telemetry, Hotspot, Capture & Diagnostics
| Method | Params | Returns |
|---|---|---|
| `wifi.radio` / `wifi.scan` | `{ interface?: "wlan0" }` | On-demand RSSI/channel/band/bitrate & nearby AP channel congestion |
| `cellular.radio` | `{}` | On-demand 5G/LTE signal & service state snapshot |
| `hotspot.set` / `hotspot.wireless` / `hotspot.p2p_repeater` | `{ enabled }` | SoftAP control & Wi-Fi Direct P2P Group Owner repeater fallback |
| `interface.set_mac` / `interface.restore_mac` | `{ interface, mac: "xx:.."\|"random" }` | MAC override with original MAC snapshot & rollback |
| `capture.start` / `capture.stop` / `capture.status` / `capture.files` / `capture.delete` | `{ interface, timeout_sec, max_bytes }` | Bounded `AF_PACKET` `.pcap` file capture |
| `capture.stream` | `{ interface, snaplen }` | Zero-disk live binary libpcap v2.4 stream (`adb exec-out "airgatectl capture stream ap0" \| wireshark -k -i -`) |
| `dns_snoop.start` / `stop` / `status` / `logs` | `{ interface, timeout_sec, limit }` | Lightweight `AF_PACKET` UDP/53 query ring buffer (200 entries) |
| `tls_snoop.start` / `stop` / `status` / `logs` / `clear` | `{ interface, timeout_sec, limit }` | Lightweight `AF_PACKET` TLS ClientHello SNI ring buffer (200 entries) |
| `network.probe` / `network.ping` / `network.egress` / `network.routes` / `lan.ports` / `network.wol` | Host/interface/port params | Interface-bound TCP probe, ICMP ping, RFC 5389 STUN NAT type, `/proc/net/route`, parallel TCP port scan, WoL |
| `power.status` / `power.set` | `{ mode: "system"\|"custom", low_battery_threshold, pause_heavy_on_lpm }` | On-demand battery/thermal state & low-battery guard |
