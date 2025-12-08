#pragma once

#include "common/json.hpp"
#include "daemon/net_driver.hpp"

#include <map>
#include <string>
#include <utility>
#include <vector>

namespace airgate {

// Manages isolated iptables/nftables AIRGATE_* chains:
// - NAT/MASQUERADE for overridden uplinks (Wi-Fi/VPN/USB)
// - Client blocking & AP isolation
// - Transparent MITM REDIRECT & DNS override
// - DNAT port forwarding
// - Carrier hotspot TTL spoofing (mangle TTL=65) & TCPMSS clamping
// - Zero-copy kernel per-client byte counters (AIRGATE_ACCT)
// - On-demand /proc/net/nf_conntrack parser
class LinuxFirewall {
 public:
  bool apply(const std::string& downstream_if,
             const std::string& uplink_if,
             const Json& config,
             const std::vector<ClientInfo>& clients);

  void rollback();

  // Zero-copy per-client byte counters (rx_bytes, tx_bytes) keyed by client IP.
  std::map<std::string, std::pair<uint64_t, uint64_t>> read_client_counters() const;

  // On-demand conntrack state snapshot (equivalent to iOS pf.states).
  std::vector<ConntrackEntry> read_conntrack(const std::string& filter_ip = "",
                                             const std::string& filter_proto = "",
                                             int limit = 200) const;

  bool is_dirty() const { return dirty_; }

 private:
  bool dirty_ = false;
};

}  // namespace airgate
