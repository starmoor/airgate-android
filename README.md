[English](#english)

# AirGate Android

把 Root 安卓手机变成极致省电的可编程随身路由器与网络网关。

原生安卓热点无法共享 VPN 代理流量，也缺乏分设备路由、单设备限速、弱网模拟与抓包能力。AirGate Android 采用纯 C++17 单线程 `epoll` 原生守护进程与隔离式 Linux 内核数据面，在空载 **0% CPU、~1.6 MB 常驻内存** 的前提下，把多上游路由、分设备 PBR、单设备 QoS/弱网实验室、局域网服务与零落盘抓包统一在同一套 Unix Socket JSON-RPC 2.0 控制面上。

### 核心能力

- **多源上游与分设备策略路由（PBR）**：基于独立 `ip rule`（`10500–10999`）与路由表（`150–199`），将热点/USB 共享流量透明导向 Wi-Fi、活跃 VPN（Clash / Sing-box / WireGuard / Tailscale `tun0`）或 USB 网卡；支持按接入设备独立指定出口，并保留老机 Wi-Fi Direct（P2P GO）中继兜底。
- **单设备限速、防缓冲膨胀与弱网实验室**：基于内核 `tc` HTB + `fq_codel` + `netem`，零用户态拷包实现按设备带宽限速、抑制延迟抖动，以及针对测试机的延迟/丢包弱网模拟。
- **零拷贝流量统计与内核调优**：在 `AIRGATE_*` 隔离链中挂零拷贝字节计数并按需读取 `/proc/net/nf_conntrack`；支持运营商热点 TTL 伪装（`TTL=65`）、TCP BBR/CUBIC 切换、PMTU MSS 钳制、AP 客户端隔离与 MAC 修改回滚。
- **局域网网关服务**：按需启用本地 `.lan` DNS 解析、mDNS/Bonjour 跨网段反射、RFC 6886 NAT-PMP 自动端口映射，以及 Linux 二层网桥 USB 网卡挂载。
- **零落盘抓包与射频/出口诊断**：基于 `AF_PACKET` 实现 `.pcap` 落盘与实时管道流抓包、DNS/TLS ClientHello SNI 嗅探；内置 Wi-Fi/5G 射频遥测、RFC 5389 STUN 公网出口与 NAT 类型检测、并行端口扫描、Ping 与 Wake-on-LAN。
- **极致省电与零后台 UI**：转发、NAT、限速与统计全程在内核态完成，空闲时阻塞在 `epoll_wait` 零轮询，关闭总开关即脏追踪回滚所有内核改动；前端 App 仅做无状态 IPC 客户端，退出不常驻内存。

架构说明与完整 JSON-RPC 2.0 接口见 [ARCHITECTURE.md](ARCHITECTURE.md)、[docs/ANDROID_DRIVER.md](docs/ANDROID_DRIVER.md) 与 [docs/PROTOCOL_ANDROID.md](docs/PROTOCOL_ANDROID.md)。

---

# English

Turn a rooted Android phone into an ultra-low-power programmable pocket router and network gateway.

Stock Android tethering bypasses VPN tunnels and exposes no per-client routing, bandwidth shaping, weak-network simulation, or packet diagnostics. AirGate Android pairs a single-threaded C++17 `epoll` native daemon with isolated Linux kernel namespaces to deliver multi-uplink routing, per-client PBR, `tc` QoS/netem, LAN services, and zero-disk live packet capture at **0% idle CPU and ~1.6 MB RSS**.

### Capabilities

- **Multi-Uplink & Per-Client PBR**: Isolated `ip rule` (`10500–10999`) and routing tables (`150–199`) route hotspot/USB clients transparently through Wi-Fi, active VPN (`tun0`), or USB Ethernet, with per-client uplink overrides and Wi-Fi Direct P2P Group Owner fallback.
- **Per-Client QoS & Weak-Network Lab**: Kernel-space `tc` HTB + `fq_codel` + `netem` for per-client bandwidth caps, bufferbloat suppression, and latency/loss injection.
- **Zero-Copy Accounting & Kernel Tuning**: Kernel byte counters in `AIRGATE_ACCT`, on-demand `/proc/net/nf_conntrack`, carrier hotspot TTL spoofing (`TTL=65`), TCP BBR/CUBIC switching, MSS clamping, AP isolation, and MAC override/restore.
- **Opt-In LAN Services**: Local `.lan` DNS resolver, mDNS reflector with loop deduplication, RFC 6886 NAT-PMP port mapping, and Linux L2 bridge USB attach/detach.
- **Capture & Diagnostics**: `AF_PACKET` `.pcap` file capture and zero-disk live pcap streaming, DNS/TLS SNI snooping, on-demand Wi-Fi/5G RF telemetry, RFC 5389 STUN NAT detector, parallel TCP port scanner, Ping, and Wake-on-LAN.
- **Low-Power & Stateless UI Ready**: Zero polling timers at idle, dirty-tracked rollback on disable/`SIGTERM`, and a clean Unix socket JSON-RPC 2.0 protocol shared with `airgatectl` and future UI frontends.

---

## Build & CLI / 构建与命令行

```sh
# Host unit & integration tests (macOS / Linux)
./build.sh host

# Cross-compile arm64-v8a with Android NDK & package Magisk/KernelSU zip
./build.sh android

# Common CLI commands on Android (root)
airgatectl status
airgatectl enable
airgatectl uplink vpn
airgatectl pbr set 192.168.43.10 tun0
airgatectl qos set 192.168.43.10 5000 80 2.5
airgatectl tuning cc bbr
airgatectl tuning ttl 65
airgatectl local-dns on
airgatectl local-dns host nas 192.168.43.50
airgatectl egress
airgatectl topology

# Zero-disk live Wireshark streaming over ADB
adb exec-out "su -c 'airgatectl capture stream ap0'" | wireshark -k -i -
```
