#pragma once

#include "common/json.hpp"

namespace airgate {

// On-demand sysfs battery & thermal inspector (zero background polling).
class LinuxPowerGuard {
 public:
  static Json read_power_state(const Json& power_config);
};

}  // namespace airgate
