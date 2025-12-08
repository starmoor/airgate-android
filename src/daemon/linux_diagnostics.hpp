#pragma once

#include "common/json.hpp"

#include <string>

namespace airgate {

class LinuxDiagnostics {
 public:
  // Interface-bound TCP connect reachability & RTT probe (SO_BINDTODEVICE on Linux).
  static Json tcp_probe(const std::string& host,
                        int port,
                        const std::string& iface,
                        int timeout_ms = 2000);

  // Wake-on-LAN UDP magic packet (6x 0xFF + 16x MAC).
  static Json send_wol(const std::string& mac,
                       const std::string& broadcast_ip = "255.255.255.255",
                       int port = 9);

  // Read current daemon RSS memory usage from /proc/self/status (VmRSS in KB).
  static int64_t current_rss_kb();
};

}  // namespace airgate
