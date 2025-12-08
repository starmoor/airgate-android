#pragma once

#include "common/json.hpp"

#include <map>
#include <string>

namespace airgate {

// Linux /proc/sys/net/* kernel gateway tuner with dirty-tracked rollback.
// Supports TCP BBR/CUBIC congestion control, ip_forward, ECN, TFO, and socket buffer caps.
class LinuxTuning {
 public:
  bool apply(const Json& gateway_config);
  void rollback();

  Json inspect() const;
  bool is_dirty() const { return !originals_.empty(); }

 private:
  bool write_sysctl(const std::string& path, const std::string& value);
  static std::string read_sysctl(const std::string& path);

  std::map<std::string, std::string> originals_;
};

}  // namespace airgate
