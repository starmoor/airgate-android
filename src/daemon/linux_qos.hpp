#pragma once

#include "common/json.hpp"

#include <string>

namespace airgate {

// Android-native per-client bandwidth shaping (tc HTB), bufferbloat control (fq_codel),
// and weak-network simulation (tc netem) on the hotspot downstream interface.
class LinuxQos {
 public:
  bool apply(const std::string& downstream_if, const Json& qos_config);
  void rollback();

  bool is_dirty() const { return dirty_; }
  int active_rules() const { return active_rules_; }

 private:
  bool dirty_ = false;
  std::string shaped_iface_;
  int active_rules_ = 0;
};

}  // namespace airgate
