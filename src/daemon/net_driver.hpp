#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace airgate {

struct NetInterface {
  std::string name;
  std::string kind;  // wifi | cellular | vpn | usb | ap | bridge | loopback | other
  bool up = false;
  bool running = false;
  std::string ipv4;
  std::string ipv6;
  std::string mac;
  int mtu = 1500;
  uint64_t rx_bytes = 0;
  uint64_t tx_bytes = 0;
};

struct ClientInfo {
  std::string ip;
  std::string mac;
  std::string iface;
  std::string hostname;
  std::string alias;
  bool reachable = false;
  bool blocked = false;
  std::string pbr_uplink;  // Empty = default gateway uplink
  uint64_t rx_bytes = 0;
  uint64_t tx_bytes = 0;
};

struct ConntrackEntry {
  std::string proto;
  std::string state;
  std::string src_ip;
  int src_port = 0;
  std::string dst_ip;
  int dst_port = 0;
  std::string reply_src_ip;
  int reply_src_port = 0;
  uint64_t orig_bytes = 0;
  uint64_t reply_bytes = 0;
};

struct CmdResult {
  int exit_code = -1;
  std::string output;
};

// Safely execute an external binary via fork+execvp (never invokes /bin/sh).
CmdResult run_exec(const std::vector<std::string>& argv);

// Classify Android/Linux interface name into protocol kind enum.
std::string classify_interface_kind(const std::string& name);

}  // namespace airgate
