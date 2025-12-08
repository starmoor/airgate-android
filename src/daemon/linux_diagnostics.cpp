#include "daemon/linux_diagnostics.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef __APPLE__
#include <mach/mach.h>
#endif

namespace airgate {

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
