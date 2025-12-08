#pragma once

#include "common/json.hpp"
#include "daemon/net_driver.hpp"

#include <string>
#include <vector>

namespace airgate {

class TopologyBuilder {
 public:
  static Json build(const Json& config,
                    const std::vector<NetInterface>& ifaces,
                    const std::string& downstream_if,
                    const std::string& uplink_if,
                    const std::vector<ClientInfo>& clients);
};

}  // namespace airgate
