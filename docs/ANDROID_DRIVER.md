# Android Platform Driver Internals

Targets rooted Android 9+ (API 28–36, `arm64-v8a` / `armeabi-v7a`) with Magisk, KernelSU, or APatch.

## 1. Kernel Namespace Isolation (Zero Conflict with Android `netd` & VPN Apps)

Android's `netd` aggressively manages its own `iptables`/`nftables` chains (`bw_*`, `tetherctrl_*`, `natctrl_*`) and `ip rule` priorities (`0–32000`). AirGate isolates every mutation into dedicated namespaces so it never corrupts `netd` or Clash/Sing-box/WireGuard/Tailscale:

| Subsystem | AirGate Owned Namespace | Rollback Guarantee |
|---|---|---|
| `iptables` / `nftables` | Dedicated chains `AIRGATE_FWD`, `AIRGATE_NAT`, `AIRGATE_MANGLE`, `AIRGATE_ACCT`, `AIRGATE_PREROUTING` jumped from top of `FORWARD` / `POSTROUTING` / `PREROUTING` | Flush & unlink `AIRGATE_*` jumps on disable / `SIGTERM` |
| Policy Routing (`ip rule`) | Priorities `10500`–`10999` (sits above Android `netd` `tether` rule at `18000`–`21000`, below local/VPN-bypass rules) | Delete all rules in priority range `10500`–`10999` on disable |
| Routing Tables (`ip route`) | Tables `150`–`199` (e.g., `150` = primary AirGate uplink, `151..198` = per-client PBR uplinks) | Flush tables `150`–`199` on disable |
| Traffic Control (`tc`) | HTB root qdisc `1:` + `fq_codel` leaves + optional `netem` child on hotspot downstream interface (`ap0`/`wlan1`/`swlan0`/`rndis0`) | `tc qdisc del dev <if> root` only if AirGate installed `1:` |
| Kernel Sysctl (`/proc/sys/net/*`) | Snapshot original values before first write | Restore only dirty-tracked keys on disable / `SIGTERM` |

## 2. Uplink & Downstream Interface Detection

Android interface names vary across SoC vendors (Qualcomm, MediaTek, Exynos, Tensor):

- **Wi-Fi STA**: `wlan0`
- **SoftAP (Hotspot)**: `ap0`, `wlan1`, `wlan2`, `swlan0`, `softap0`
- **Wi-Fi Direct (P2P Repeater Fallback)**: `p2p-wlan0-0`, `p2p0`
- **Cellular**: `rmnet_data*`, `rmnet0`, `ccmni*`, `wwan0`
- **VPN / Proxy TUN**: `tun0`, `tun1`, `wg0`, `tailscale0`
- **USB Tethering (Downstream)**: `rndis0`, `ncm0`, `usb0` (when in gadget mode)
- **USB Ethernet (OTG WAN Uplink)**: `eth0`, `eth1`, `enx*`, `usb0` (when upstream router provides gateway)
- **Bluetooth PAN**: `bt-pan`

## 3. Android-Native Capabilities Beyond iOS

### 3.1 Transparent VPN Sharing & Per-Client PBR (`pbr.*`)
Android's `netd` routes tethering traffic via `ip rule pref 18000 iif <tether_if> lookup <upstream_table>`, which bypasses `tun0`. AirGate inserts:
- Global uplink override (`pref 10600`): `ip rule add iif <downstream_if> lookup 150` where table `150` has `default dev <uplink_if>` + `MASQUERADE` on `<uplink_if>`.
- Per-client PBR (`pref 10510`): `ip rule add iif <downstream_if> from <client_ip> lookup <table_id>`, allowing different connected devices to exit via different uplinks simultaneously (e.g., laptop -> `tun0`, console -> `wlan0` or `rmnet_data0`).

### 3.2 Zero-Copy Kernel Byte Accounting
Instead of tapping every packet into userspace via BPF/AF_PACKET just to compute throughput, AirGate adds per-client accounting rules in `AIRGATE_ACCT` (`-s <ip>` / `-d <ip>` with no target jump) and reads exact byte/packet counters on-demand via `iptables -L AIRGATE_ACCT -v -n -x` (or nftables JSON counters). Zero CPU cost between UI refreshes.

### 3.3 Per-Client Bandwidth Limit, Bufferbloat Control & Weak-Network Lab (`qos.*`)
- **Rate Limiting**: `tc` HTB class per client IP with `u32` filter matching `dst` (download) and IFB/ingress or `mangle` mark for upload, paired with `fq_codel` leaf qdiscs to eliminate bufferbloat.
- **Weak-Network Simulation (`netem`)**: Attach `netem delay <ms> <jitter> loss <pct>%` to a specific client's class for mobile QA testing.

### 3.4 Carrier Hotspot TTL Spoofing (`gateway.ttl_fix`)
`iptables -t mangle -A AIRGATE_MANGLE -i <downstream_if> -j TTL --ttl-set 65` (and `ip6tables` HL `65`), preventing carrier tethering throttling based on decremented TTL=63.

### 3.5 TCP BBR Congestion Control
Reads `/proc/sys/net/ipv4/tcp_available_congestion_control` and switches `/proc/sys/net/ipv4/tcp_congestion_control` (e.g., `bbr` / `cubic`) with dirty-tracked rollback.

## 4. Background Timers & Wakeup Sources Inventory (Low-Power Audit)

| Module | Wakeup Source | Active Gate | Idle / Disabled State |
|---|---|---|---|
| `RpcServer` | `epoll` on Unix domain socket | Always listening (blocking `epoll_wait`) | 0% CPU, 0 wakeups until client connects |
| `LinuxNetlink` | `epoll` on `NETLINK_ROUTE` socket | Registered only when `enabled == true` | Unregistered & fd closed when `enabled == false` |
| `FailoverWatcher` | `timerfd` (10s, coarse slack) | Armed only when `enabled && failover_enabled && hotspot_active` | Disarmed when hotspot down or disabled |
| `IdleAutoOff` | `timerfd` (30s, coarse slack) | Armed only when `enabled && auto_off_idle_sec > 0 && hotspot_active` | Disarmed when hotspot down or disabled |
| `Capture / Snoop` | `epoll` on `AF_PACKET` + one-shot timeout `timerfd` | On-demand RPC only | Socket closed immediately on stop/disconnect/timeout |
| `PowerGuard` | On-demand sysfs read + optional `NETLINK_KOBJECT_UEVENT` (`power_supply`) | Registered only when `enabled && power.mode == "custom"` | Default `system` mode: unregistered, zero wakeups |
