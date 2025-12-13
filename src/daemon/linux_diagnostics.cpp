#include "daemon/linux_diagnostics.hpp"
#include "daemon/net_driver.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <fstream>
#include <netdb.h>
#include <poll.h>
#include <sstream>
#include <sys/socket.h>
#include <unistd.h>

#ifdef __APPLE__
#include <mach/mach.h>
#endif

namespace airgate {

std::vector<int> parse_port_spec(const std::string& spec) {
  std::vector<int> ports;
  if (spec.empty()) {
    return {21, 22, 23, 53, 80, 139, 443, 445, 548, 554, 1080, 1883,
            3000, 3306, 3389, 5000, 5353, 5432, 6379, 7890, 8080, 8443, 8888, 9090};
  }
  std::istringstream iss(spec);
  std::string tok;
  while (std::getline(iss, tok, ',') && ports.size() < 512) {
    size_t dash = tok.find('-');
    if (dash != std::string::npos) {
      int a = std::atoi(tok.substr(0, dash).c_str());
      int b = std::atoi(tok.substr(dash + 1).c_str());
      if (a < 1) a = 1;
      if (b > 65535) b = 65535;
      for (int p = a; p <= b && ports.size() < 512; ++p) ports.push_back(p);
    } else {
      int p = std::atoi(tok.c_str());
      if (p >= 1 && p <= 65535) ports.push_back(p);
    }
  }
  return ports;
}

void build_stun_binding_request(uint8_t out[20], uint8_t txid[12]) {
  std::memset(out, 0, 20);
  // Message Type: 0x0001 (Binding Request), Length: 0x0000
  out[0] = 0x00;
  out[1] = 0x01;
  // Magic Cookie: 0x2112A442
  out[4] = 0x21;
  out[5] = 0x12;
  out[6] = 0xA4;
  out[7] = 0x42;
  uint32_t seed = static_cast<uint32_t>(std::time(nullptr)) ^ 0x5A3C91E7u;
  for (int i = 0; i < 12; ++i) {
    seed = seed * 1103515245u + 12345u;
    txid[i] = static_cast<uint8_t>((seed >> 16) & 0xFF);
    out[8 + i] = txid[i];
  }
}

bool parse_stun_xor_mapped_address(const uint8_t* resp, size_t len,
                                   const uint8_t expected_txid[12],
                                   std::string& mapped_ip, uint16_t& mapped_port) {
  if (len < 20) return false;
  if (resp[0] != 0x01 || resp[1] != 0x01) return false;  // Binding Success Response
  if (resp[4] != 0x21 || resp[5] != 0x12 || resp[6] != 0xA4 || resp[7] != 0x42) return false;
  if (std::memcmp(resp + 8, expected_txid, 12) != 0) return false;

  size_t pos = 20;
  while (pos + 4 <= len) {
    uint16_t attr_type = static_cast<uint16_t>((resp[pos] << 8) | resp[pos + 1]);
    uint16_t attr_len = static_cast<uint16_t>((resp[pos + 2] << 8) | resp[pos + 3]);
    pos += 4;
    if (pos + attr_len > len) break;
    // 0x0020 XOR-MAPPED-ADDRESS, 0x0001 MAPPED-ADDRESS
    if ((attr_type == 0x0020 || attr_type == 0x0001) && attr_len >= 8 && resp[pos + 1] == 0x01) {
      uint16_t raw_port = static_cast<uint16_t>((resp[pos + 2] << 8) | resp[pos + 3]);
      mapped_port = (attr_type == 0x0020) ? static_cast<uint16_t>(raw_port ^ 0x2112u) : raw_port;
      uint8_t ipb[4];
      const uint8_t cookie[4] = {0x21, 0x12, 0xA4, 0x42};
      for (int i = 0; i < 4; ++i) {
        ipb[i] = (attr_type == 0x0020) ? static_cast<uint8_t>(resp[pos + 4 + i] ^ cookie[i])
                                       : resp[pos + 4 + i];
      }
      char buf[INET_ADDRSTRLEN] = {};
      ::inet_ntop(AF_INET, ipb, buf, sizeof(buf));
      mapped_ip = buf;
      return true;
    }
    pos += (attr_len + 3u) & ~3u;
  }
  return false;
}

Json LinuxDiagnostics::tcp_probe(const std::string& host,
                                 int port,
                                 const std::string& iface,
                                 int timeout_ms) {
  Json out = Json::object();
  out["host"] = host;
  out["port"] = port;
  out["interface"] = iface;
  out["ok"] = false;

  struct addrinfo hints {};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  struct addrinfo* res = nullptr;
  std::string port_s = std::to_string(port);
  if (::getaddrinfo(host.c_str(), port_s.c_str(), &hints, &res) != 0 || !res) {
    out["error"] = "dns_resolve_failed";
    return out;
  }

  int fd = ::socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (fd < 0) {
    ::freeaddrinfo(res);
    out["error"] = "socket_failed";
    return out;
  }

#ifdef __linux__
  if (!iface.empty()) {
    ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface.c_str(),
                 static_cast<socklen_t>(iface.size() + 1));
  }
#endif

  int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);

  auto t0 = std::chrono::steady_clock::now();
  int rc = ::connect(fd, res->ai_addr, res->ai_addrlen);
  bool connected = (rc == 0);
  if (!connected && errno == EINPROGRESS) {
    struct pollfd pfd {};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    if (::poll(&pfd, 1, timeout_ms) > 0) {
      int so_err = 0;
      socklen_t len = sizeof(so_err);
      if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0 && so_err == 0) {
        connected = true;
      }
    }
  }
  auto t1 = std::chrono::steady_clock::now();
  double rtt_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

  ::close(fd);
  ::freeaddrinfo(res);

  out["ok"] = connected;
  out["rtt_ms"] = rtt_ms;
  return out;
}

Json LinuxDiagnostics::ping(const std::string& host,
                            const std::string& iface,
                            int count,
                            int timeout_ms) {
  if (count < 1 || count > 10) count = 4;
  int wait_sec = std::max(1, timeout_ms / 1000);
  std::vector<std::string> cmd = {"ping", "-c", std::to_string(count),
                                  "-W", std::to_string(wait_sec)};
  if (!iface.empty()) {
    cmd.push_back("-I");
    cmd.push_back(iface);
  }
  cmd.push_back(host);

  auto r = run_exec(cmd);
  Json out = Json::object();
  out["host"] = host;
  out["interface"] = iface;
  out["ok"] = (r.exit_code == 0);
  out["raw"] = r.output;
  return out;
}

Json LinuxDiagnostics::egress_stun(const std::string& iface) {
  Json out = Json::object();
  out["interface"] = iface;
  out["ok"] = false;

  const std::pair<const char*, int> servers[2] = {
      {"stun.l.google.com", 19302},
      {"stun.cloudflare.com", 3478}
  };

  int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    out["error"] = "socket_failed";
    return out;
  }
#ifdef __linux__
  if (!iface.empty()) {
    ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface.c_str(),
                 static_cast<socklen_t>(iface.size() + 1));
  }
#endif
  struct timeval tv {1, 500000};
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  std::string ips[2];
  uint16_t ports[2] = {0, 0};
  int ok_cnt = 0;

  for (int i = 0; i < 2; ++i) {
    struct addrinfo hints {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo* res = nullptr;
    if (::getaddrinfo(servers[i].first, std::to_string(servers[i].second).c_str(),
                      &hints, &res) != 0 || !res) {
      continue;
    }
    uint8_t req[20], txid[12];
    build_stun_binding_request(req, txid);
    ::sendto(fd, req, sizeof(req), 0, res->ai_addr, res->ai_addrlen);
    uint8_t resp[512];
    ssize_t n = ::recv(fd, resp, sizeof(resp), 0);
    ::freeaddrinfo(res);
    if (n > 0 && parse_stun_xor_mapped_address(resp, static_cast<size_t>(n),
                                               txid, ips[ok_cnt], ports[ok_cnt])) {
      ++ok_cnt;
    }
  }
  ::close(fd);

  out["stun_servers_ok"] = ok_cnt;
  if (ok_cnt > 0) {
    out["ok"] = true;
    out["public_ip"] = ips[0];
    out["stun_mapped_ip"] = ips[0];
    out["stun_mapped_port"] = static_cast<int64_t>(ports[0]);
    if (ok_cnt == 2) {
      out["nat_type"] = (ips[0] == ips[1] && ports[0] == ports[1]) ? "Cone NAT" : "Symmetric NAT";
    } else {
      out["nat_type"] = "Unknown (1 server)";
    }
  }
  return out;
}

Json LinuxDiagnostics::lan_ports(const std::string& host,
                                 const std::string& port_spec,
                                 int timeout_ms,
                                 const std::string& iface) {
  auto ports = parse_port_spec(port_spec);
  auto t0 = std::chrono::steady_clock::now();

  Json open_ports = Json::array();
  struct addrinfo hints {};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  struct addrinfo* base = nullptr;
  if (::getaddrinfo(host.c_str(), "80", &hints, &base) != 0 || !base) {
    Json err = Json::object();
    err["host"] = host;
    err["error"] = "resolve_failed";
    return err;
  }

  struct sockaddr_in target {};
  std::memcpy(&target, base->ai_addr, sizeof(target));
  char resolved[INET_ADDRSTRLEN] = {};
  ::inet_ntop(AF_INET, &target.sin_addr, resolved, sizeof(resolved));
  ::freeaddrinfo(base);

  // Batch up to 32 concurrent non-blocking sockets
  for (size_t offset = 0; offset < ports.size(); offset += 32) {
    size_t batch = std::min<size_t>(32, ports.size() - offset);
    std::vector<struct pollfd> pfds;
    std::vector<int> batch_ports;
    pfds.reserve(batch);
    batch_ports.reserve(batch);

    for (size_t i = 0; i < batch; ++i) {
      int p = ports[offset + i];
      int fd = ::socket(AF_INET, SOCK_STREAM, 0);
      if (fd < 0) continue;
#ifdef __linux__
      if (!iface.empty()) {
        ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface.c_str(),
                     static_cast<socklen_t>(iface.size() + 1));
      }
#endif
      int fl = ::fcntl(fd, F_GETFL, 0);
      if (fl >= 0) ::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
      struct sockaddr_in dst = target;
      dst.sin_port = htons(static_cast<uint16_t>(p));
      ::connect(fd, reinterpret_cast<struct sockaddr*>(&dst), sizeof(dst));
      pfds.push_back(pollfd{fd, POLLOUT, 0});
      batch_ports.push_back(p);
    }

    if (!pfds.empty()) {
      ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), timeout_ms);
      for (size_t i = 0; i < pfds.size(); ++i) {
        if (pfds[i].revents & POLLOUT) {
          int so_err = 0;
          socklen_t len = sizeof(so_err);
          if (::getsockopt(pfds[i].fd, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0 && so_err == 0) {
            Json op = Json::object();
            op["port"] = batch_ports[i];
            open_ports.push_back(std::move(op));
          }
        }
        ::close(pfds[i].fd);
      }
    }
  }

  auto t1 = std::chrono::steady_clock::now();
  Json out = Json::object();
  out["host"] = host;
  out["resolved_ip"] = resolved;
  out["scanned_count"] = static_cast<int64_t>(ports.size());
  out["open_count"] = static_cast<int64_t>(open_ports.as_array().size());
  out["duration_ms"] = std::chrono::duration<double, std::milli>(t1 - t0).count();
  out["open_ports"] = std::move(open_ports);
  return out;
}

Json LinuxDiagnostics::routes_table() {
  Json arr = Json::array();
#ifdef __linux__
  std::ifstream f("/proc/net/route");
  std::string line;
  if (f.is_open()) {
    std::getline(f, line);  // skip header
    while (std::getline(f, line)) {
      std::istringstream iss(line);
      std::string iface;
      unsigned long dst = 0, gw = 0, flags = 0, ref = 0, use = 0, metric = 0, mask = 0;
      if (!(iss >> iface >> std::hex >> dst >> gw >> flags >> std::dec >> ref >> use >> metric >> std::hex >> mask)) {
        continue;
      }
      auto fmt_ip = [](unsigned long v) -> std::string {
        struct in_addr a {};
        a.s_addr = static_cast<uint32_t>(v);
        char b[INET_ADDRSTRLEN] = {};
        ::inet_ntop(AF_INET, &a, b, sizeof(b));
        return b;
      };
      Json r = Json::object();
      r["interface"] = iface;
      r["destination"] = fmt_ip(dst);
      r["gateway"] = fmt_ip(gw);
      r["mask"] = fmt_ip(mask);
      r["metric"] = static_cast<int64_t>(metric);
      arr.push_back(std::move(r));
    }
  }
#endif
  Json out = Json::object();
  out["routes"] = std::move(arr);
  return out;
}

Json LinuxDiagnostics::send_wol(const std::string& mac,
                                const std::string& broadcast_ip,
                                int port) {
  Json out = Json::object();
  out["mac"] = mac;
  out["broadcast"] = broadcast_ip;
  out["port"] = port;
  out["ok"] = false;

  unsigned int bytes[6];
  if (std::sscanf(mac.c_str(), "%x:%x:%x:%x:%x:%x",
                  &bytes[0], &bytes[1], &bytes[2],
                  &bytes[3], &bytes[4], &bytes[5]) != 6) {
    out["error"] = "invalid_mac";
    return out;
  }

  unsigned char packet[102];
  std::memset(packet, 0xFF, 6);
  for (int i = 0; i < 16; ++i) {
    for (int j = 0; j < 6; ++j) {
      packet[6 + i * 6 + j] = static_cast<unsigned char>(bytes[j] & 0xFF);
    }
  }

  int fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (fd < 0) {
    out["error"] = "socket_failed";
    return out;
  }
  int yes = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, sizeof(yes));

  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<uint16_t>(port));
  ::inet_pton(AF_INET, broadcast_ip.c_str(), &addr.sin_addr);

  ssize_t sent = ::sendto(fd, packet, sizeof(packet), 0,
                          reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
  ::close(fd);

  out["ok"] = (sent == static_cast<ssize_t>(sizeof(packet)));
  out["bytes"] = static_cast<int64_t>(sent > 0 ? sent : 0);
  return out;
}

int64_t LinuxDiagnostics::current_rss_kb() {
#ifdef __linux__
  std::ifstream f("/proc/self/status");
  std::string line;
  while (std::getline(f, line)) {
    if (line.rfind("VmRSS:", 0) == 0) {
      long kb = 0;
      if (std::sscanf(line.c_str() + 6, "%ld", &kb) == 1) return kb;
    }
  }
  return 0;
#elif defined(__APPLE__)
  struct mach_task_basic_info info {};
  mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
  if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                reinterpret_cast<task_info_t>(&info), &count) == KERN_SUCCESS) {
    return static_cast<int64_t>(info.resident_size / 1024);
  }
  return 0;
#else
  return 0;
#endif
}

}  // namespace airgate
