#pragma once

#include "common/json.hpp"
#include "daemon/net_driver.hpp"

#include <string>
#include <vector>

namespace airgate {

// Manages Linux Policy-Based Routing (ip rule pref 10500..10999, tables 150..199).
// Completely isolated from Android netd (pref 18000+) with dirty-tracked rollback.
class LinuxRouting {
 public:
  static constexpr int kPrefPbrBase = 10510;
  static constexpr int kPrefGlobalUplink = 10600;
  static constexpr int kTableGlobal = 150;
  static constexpr int kTablePbrBase = 151;

  // Resolve effective uplink interface given config + current interface inventory.
  std::string resolve_uplink(const Json& config,
                             const std::vector<NetInterface>& ifaces) const;

  // Apply global downstream -> uplink policy route + per-client PBR rules.
  bool apply(const std::string& downstream_if,
             const std::string& global_uplink,
             const Json& pbr_config);

  // Remove only AirGate-owned ip rules (10500..10999) and flush tables 150..199.
  void rollback();

  bool is_dirty() const { return dirty_; }
  int active_pbr_count() const { return active_pbr_count_; }

 private:
  bool apply_table_default(int table_id, const std::string& uplink_if);

  bool dirty_ = false;
  int active_pbr_count_ = 0;
  std::vector<int> dirty_tables_;
  std::vector<int> dirty_prefs_;
};

}  // namespace airgate
