#pragma once

#include <string>

namespace airgate {

struct IPv4Classification {
  std::string kind;   // "Fake-IP", "CGNAT", "Link-Local", "Loopback", "Private", "Public", "Invalid"
  std::string badge;  // Compact UI/CLI badge
  bool is_public = false;
};

IPv4Classification classify_ipv4(const std::string& ip);

}  // namespace airgate
