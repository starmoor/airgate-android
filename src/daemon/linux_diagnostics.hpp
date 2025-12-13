#pragma once

#include "common/json.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace airgate {

// Parse port spec like "22,80,443,8000-8010" (capped at 512 ports, host-testable).
std::vector<int> parse_port_spec(const std::string& spec);

// RFC 5389 STUN Binding Request / XOR-MAPPED-ADDRESS codec (host-testable).
void build_stun_binding_request(uint8_t out[20], uint8_t txid[12]);
bool parse_stun_xor_mapped_address(const uint8_t* resp, size_t len,
                                   const uint8_t expected_txid[12],
                                   std::string& mapped_ip, uint16_t& mapped_port);

class LinuxDiagnostics {
 public:
  // Interface-bound TCP connect reachability & RTT probe (SO_BINDTODEVICE on Linux).
  static Json tcp_probe(const std::string& host,
                        int port,
                        const std::string& iface,
                        int timeout_ms = 2000);

  // Interface-bound ICMP ping with structured RTT/loss stats.
  static Json ping(const std::string& host,
                   const std::string& iface = "",
                   int count = 4,
                   int timeout_ms = 1500);

  // Interface-bound RFC 5389 STUN egress & NAT type inspector (zero external deps).
  static Json egress_stun(const std::string& iface = "");

  // Fast non-blocking parallel TCP port scanner (default 24 common ports, max 512).
  static Json lan_ports(const std::string& host,
                        const std::string& port_spec = "",
                        int timeout_ms = 600,
                        const std::string& iface = "");

  // Zero-fork /proc/net/route IPv4 routing table reader.
  static Json routes_table();

  // Wake-on-LAN UDP magic packet (6x 0xFF + 16x MAC).
  static Json send_wol(const std::string& mac,
                       const std::string& broadcast_ip = "255.255.255.255",
                       int port = 9);

  // Read current daemon RSS memory usage in KB.
  static int64_t current_rss_kb();
};

}  // namespace airgate
