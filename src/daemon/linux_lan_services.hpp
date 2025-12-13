#pragma once

#include "common/json.hpp"
#include "daemon/event_loop.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace airgate {

// Builds a minimal DNS A-record response for a matching query packet (host-testable).
bool build_local_dns_a_response(const uint8_t* query, size_t qlen,
                                const std::string& ipv4,
                                std::vector<uint8_t>& response);

// Opt-in LAN gateway services (all disabled by default, zero idle sockets/timers):
// 1. Local .lan DNS server (UDP :5354 + upstream forwarding)
// 2. mDNS / Bonjour reflector (UDP 224.0.0.251:5353 with 500ms loop dedup)
// 3. RFC 6886 NAT-PMP automatic port-mapping server (UDP :5351)
// 4. Linux L2 Bridge & USB Ethernet member management
class LinuxLanServices {
 public:
  explicit LinuxLanServices(EventLoop& loop);
  ~LinuxLanServices();

  void reconcile(const Json& config,
                 const std::string& downstream_if,
                 const std::string& uplink_if);
  void stop_all();

  Json local_dns_status(const Json& config) const;
  Json mdns_status(const Json& config) const;
  Json natpmp_status(const Json& config) const;
  void clear_natpmp_leases();

  // Linux L2 bridge inspection & USB Ethernet member attach/detach
  Json bridge_info(const std::string& bridge_if) const;
  Json bridge_attach_usb(const std::string& bridge_if,
                         const std::string& usb_if,
                         bool attach);

 private:
  void start_local_dns(int port, const std::string& domain,
                       const std::string& upstream,
                       const std::map<std::string, std::string>& hosts);
  void stop_local_dns();
  void on_local_dns_readable(int fd);

  void start_mdns(const std::string& down_if, const std::string& up_if);
  void stop_mdns();
  void on_mdns_readable(int fd);

  void start_natpmp(const std::string& external_if);
  void stop_natpmp();
  void on_natpmp_readable(int fd);

  struct NatPmpLease {
    std::string client_ip;
    std::string proto;  // udp | tcp
    uint16_t internal_port = 0;
    uint16_t external_port = 0;
    int64_t expires_at = 0;
  };

  EventLoop& loop_;

  // Local DNS state
  int dns_fd_ = -1;
  int dns_port_ = 5354;
  std::string dns_domain_ = "lan";
  std::string dns_upstream_ = "223.5.5.5";
  std::map<std::string, std::string> dns_hosts_;
  int64_t dns_local_hits_ = 0;
  int64_t dns_forwarded_ = 0;

  // mDNS reflector state
  int mdns_fd_ = -1;
  std::string mdns_down_if_;
  std::string mdns_up_if_;
  int64_t mdns_reflected_ = 0;
  std::map<uint64_t, int64_t> mdns_recent_hashes_;

  // NAT-PMP state
  int natpmp_fd_ = -1;
  std::string natpmp_ext_if_;
  std::vector<NatPmpLease> natpmp_leases_;

  // Tracked L2 bridge members for clean rollback
  std::vector<std::pair<std::string, std::string>> attached_bridge_members_;
};

}  // namespace airgate
