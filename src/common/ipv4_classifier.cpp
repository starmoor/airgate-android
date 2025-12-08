#include "common/ipv4_classifier.hpp"

#include <arpa/inet.h>
#include <cstdint>

namespace airgate {

IPv4Classification classify_ipv4(const std::string& ip) {
  struct in_addr addr {};
  if (::inet_pton(AF_INET, ip.c_str(), &addr) != 1) {
    return {"Invalid", "Invalid", false};
  }
  uint32_t v = ntohl(addr.s_addr);

  // 198.18.0.0/15 (RFC 2544 benchmark, commonly Clash / Sing-box Fake-IP)
  if ((v & 0xFFFE0000u) == 0xC6120000u) {
    return {"Fake-IP", "Fake-IP", false};
  }
  // 100.64.0.0/10 (RFC 6598 CGNAT / Tailscale)
  if ((v & 0xFFC00000u) == 0x64400000u) {
    return {"CGNAT", "CGNAT", false};
  }
  // 169.254.0.0/16 (Link-Local)
  if ((v & 0xFFFF0000u) == 0xA9FE0000u) {
    return {"Link-Local", "Link-Local", false};
  }
  // 127.0.0.0/8 (Loopback)
  if ((v & 0xFF000000u) == 0x7F000000u) {
    return {"Loopback", "Loopback", false};
  }
  // RFC 1918 Private: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
  if ((v & 0xFF000000u) == 0x0A000000u ||
      (v & 0xFFF00000u) == 0xAC100000u ||
      (v & 0xFFFF0000u) == 0xC0A80000u) {
    return {"Private", "LAN", false};
  }
  return {"Public", "Public", true};
}

}  // namespace airgate
