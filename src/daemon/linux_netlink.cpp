#include "daemon/linux_netlink.hpp"
#include "common/log.hpp"

#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <ifaddrs.h>
#include <map>
#include <net/if.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netpacket/packet.h>
#else
#include <net/if_dl.h>
#endif

namespace airgate {

CmdResult run_exec(const std::vector<std::string>& argv) {
  CmdResult res;
  if (argv.empty()) return res;

  int pipefd[2];
  if (::pipe(pipefd) != 0) return res;

  pid_t pid = ::fork();
  if (pid < 0) {
    ::close(pipefd[0]);
    ::close(pipefd[1]);
    return res;
  }

  if (pid == 0) {
    ::close(pipefd[0]);
    ::dup2(pipefd[1], STDOUT_FILENO);
    ::dup2(pipefd[1], STDERR_FILENO);
    ::close(pipefd[1]);

    std::vector<char*> cargs;
    cargs.reserve(argv.size() + 1);
    for (const auto& a : argv) cargs.push_back(const_cast<char*>(a.c_str()));
    cargs.push_back(nullptr);

    ::execvp(cargs[0], cargs.data());
    ::_exit(127);
  }

  ::close(pipefd[1]);
  char buf[1024];
  ssize_t n = 0;
  while ((n = ::read(pipefd[0], buf, sizeof(buf))) > 0) {
    if (res.output.size() < 64 * 1024) {
      res.output.append(buf, static_cast<size_t>(n));
    }
  }
  ::close(pipefd[0]);

  int status = 0;
  if (::waitpid(pid, &status, 0) > 0 && WIFEXITED(status)) {
    res.exit_code = WEXITSTATUS(status);
  }
  return res;
}

std::string classify_interface_kind(const std::string& name) {
  if (name == "lo" || name == "lo0") return "loopback";
  if (name.rfind("ap", 0) == 0 || name.rfind("swlan", 0) == 0 ||
      name.rfind("softap", 0) == 0 || name == "wlan1" || name == "wlan2" ||
      name.rfind("p2p-", 0) == 0) {
    return "ap";
  }
  if (name.rfind("wlan", 0) == 0 || name == "en0") return "wifi";
  if (name.rfind("rmnet", 0) == 0 || name.rfind("ccmni", 0) == 0 ||
      name.rfind("wwan", 0) == 0 || name.rfind("pdp_ip", 0) == 0) {
    return "cellular";
  }
  if (name.rfind("tun", 0) == 0 || name.rfind("wg", 0) == 0 ||
      name.rfind("tailscale", 0) == 0 || name.rfind("utun", 0) == 0) {
    return "vpn";
  }
  if (name.rfind("eth", 0) == 0 || name.rfind("enx", 0) == 0 ||
      name.rfind("rndis", 0) == 0 || name.rfind("ncm", 0) == 0 ||
      name.rfind("usb", 0) == 0) {
    return "usb";
  }
  if (name.rfind("br", 0) == 0 || name.rfind("bridge", 0) == 0) return "bridge";
  return "other";
}

namespace {
uint64_t read_sysfs_u64(const std::string& path) {
  std::ifstream f(path);
  uint64_t v = 0;
  if (f.is_open()) f >> v;
  return v;
}

std::string read_sysfs_str(const std::string& path) {
  std::ifstream f(path);
  std::string s;
  if (f.is_open()) std::getline(f, s);
  return s;
}
}  // namespace

LinuxNetlink::LinuxNetlink(EventLoop& loop) : loop_(loop) {}

LinuxNetlink::~LinuxNetlink() {
  stop_watching();
}

bool LinuxNetlink::start_watching(ChangeCallback cb) {
  cb_ = std::move(cb);
#ifdef __linux__
  if (nl_fd_ >= 0) return true;
  nl_fd_ = ::socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (nl_fd_ < 0) return false;

  struct sockaddr_nl addr {};
  addr.nl_family = AF_NETLINK;
  addr.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_NEIGH;
  if (::bind(nl_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(nl_fd_);
    nl_fd_ = -1;
    return false;
  }
  return loop_.add_fd(nl_fd_, EventLoop::kReadable,
                      [this](int fd, uint32_t ev) { on_netlink_readable(fd, ev); });
#else
  return true;
#endif
}

void LinuxNetlink::stop_watching() {
  if (nl_fd_ >= 0) {
    loop_.remove_fd(nl_fd_);
    ::close(nl_fd_);
    nl_fd_ = -1;
  }
  cb_ = nullptr;
}

void LinuxNetlink::on_netlink_readable(int fd, uint32_t) {
#ifdef __linux__
  char buf[8192];
  bool received = false;
  while (true) {
    ssize_t n = ::recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n > 0) {
      received = true;
    } else {
      break;
    }
  }
  if (received && cb_) {
    cb_();
  }
#endif
}

std::vector<NetInterface> LinuxNetlink::list_interfaces() const {
  std::map<std::string, NetInterface> by_name;
  struct ifaddrs* ifa_list = nullptr;
  if (::getifaddrs(&ifa_list) != 0 || !ifa_list) {
    return {};
  }

  for (struct ifaddrs* ifa = ifa_list; ifa != nullptr; ifa = ifa->ifa_next) {
    if (!ifa->ifa_name) continue;
    std::string name = ifa->ifa_name;
    auto& entry = by_name[name];
    if (entry.name.empty()) {
      entry.name = name;
      entry.kind = classify_interface_kind(name);
      entry.up = (ifa->ifa_flags & IFF_UP) != 0;
      entry.running = (ifa->ifa_flags & IFF_RUNNING) != 0;
    }
    if (!ifa->ifa_addr) continue;

    if (ifa->ifa_addr->sa_family == AF_INET) {
      char buf[INET_ADDRSTRLEN] = {};
      auto* sin = reinterpret_cast<struct sockaddr_in*>(ifa->ifa_addr);
      if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
        entry.ipv4 = buf;
      }
    } else if (ifa->ifa_addr->sa_family == AF_INET6) {
      char buf[INET6_ADDRSTRLEN] = {};
      auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(ifa->ifa_addr);
      if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) {
        // Prefer global IPv6 over link-local fe80::
        std::string v6 = buf;
        if (entry.ipv6.empty() || v6.rfind("fe80:", 0) != 0) {
          entry.ipv6 = v6;
        }
      }
    }
#ifdef __linux__
    else if (ifa->ifa_addr->sa_family == AF_PACKET) {
      auto* sll = reinterpret_cast<struct sockaddr_ll*>(ifa->ifa_addr);
      if (sll->sll_halen == 6) {
        char mac[24];
        std::snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                      sll->sll_addr[0], sll->sll_addr[1], sll->sll_addr[2],
                      sll->sll_addr[3], sll->sll_addr[4], sll->sll_addr[5]);
        entry.mac = mac;
      }
    }
#else
    else if (ifa->ifa_addr->sa_family == AF_LINK) {
      auto* sdl = reinterpret_cast<struct sockaddr_dl*>(ifa->ifa_addr);
      if (sdl->sdl_alen == 6) {
        const auto* ll = reinterpret_cast<const unsigned char*>(LLADDR(sdl));
        char mac[24];
        std::snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                      ll[0], ll[1], ll[2], ll[3], ll[4], ll[5]);
        entry.mac = mac;
      }
    }
#endif
  }
  ::freeifaddrs(ifa_list);

  std::vector<NetInterface> out;
  out.reserve(by_name.size());
  for (auto& kv : by_name) {
#ifdef __linux__
    const std::string base = "/sys/class/net/" + kv.first;
    kv.second.rx_bytes = read_sysfs_u64(base + "/statistics/rx_bytes");
    kv.second.tx_bytes = read_sysfs_u64(base + "/statistics/tx_bytes");
    uint64_t mtu = read_sysfs_u64(base + "/mtu");
    if (mtu > 0) kv.second.mtu = static_cast<int>(mtu);
    if (kv.second.mac.empty()) {
      kv.second.mac = read_sysfs_str(base + "/address");
    }
#endif
    out.push_back(std::move(kv.second));
  }
  return out;
}

std::vector<ClientInfo> LinuxNetlink::list_neighbors(const std::string& filter_iface) const {
  std::vector<ClientInfo> clients;
#ifdef __linux__
  // Parse /proc/net/arp (zero fork overhead)
  std::ifstream f("/proc/net/arp");
  std::string line;
  if (f.is_open()) {
    std::getline(f, line);  // skip header
    while (std::getline(f, line)) {
      std::istringstream iss(line);
      std::string ip, hw_type, flags, mac, mask, dev;
      if (!(iss >> ip >> hw_type >> flags >> mac >> mask >> dev)) continue;
      if (mac == "00:00:00:00:00:00") continue;
      if (!filter_iface.empty() && dev != filter_iface) continue;
      ClientInfo c;
      c.ip = ip;
      c.mac = mac;
      c.iface = dev;
      c.reachable = (flags != "0x0");
      clients.push_back(std::move(c));
    }
  }
#endif
  return clients;
}

std::string LinuxNetlink::detect_downstream_interface(
    const std::vector<NetInterface>& ifaces,
    const std::string& configured) const {
  if (!configured.empty() && configured != "auto") {
    for (const auto& iface : ifaces) {
      if (iface.name == configured && iface.up) return iface.name;
    }
    return "";
  }
  // Prefer SoftAP interfaces (ap0, wlan1, swlan0, p2p-*) then USB tether (rndis0, ncm0) then bt-pan
  for (const auto& iface : ifaces) {
    if (iface.up && !iface.ipv4.empty() && iface.kind == "ap") return iface.name;
  }
  for (const auto& iface : ifaces) {
    if (iface.up && !iface.ipv4.empty() &&
        (iface.name.rfind("rndis", 0) == 0 || iface.name.rfind("ncm", 0) == 0)) {
      return iface.name;
    }
  }
  for (const auto& iface : ifaces) {
    if (iface.up && !iface.ipv4.empty() && iface.name == "bt-pan") return iface.name;
  }
  return "";
}

}  // namespace airgate
