#include "daemon/linux_routing.hpp"
#include "common/log.hpp"

#include <algorithm>
#include <set>

namespace airgate {

std::string LinuxRouting::resolve_uplink(
    const Json& config,
    const std::vector<NetInterface>& ifaces) const {
  const Json& uplink = config.get("uplink");
  std::string mode = uplink.get("mode").as_string("auto");
  std::string explicit_if = uplink.get("interface").as_string("");

  if (mode == "native") return "";

  std::set<std::string> excluded;
  for (const auto& item : uplink.get("excluded_tuns").as_array()) {
    if (item.is_string()) excluded.insert(item.as_string());
  }

  auto find_by_name = [&](const std::string& name) -> std::string {
    for (const auto& i : ifaces) {
      if (i.name == name && i.up && !i.ipv4.empty()) return i.name;
    }
    return "";
  };
  auto find_by_kind = [&](const std::string& kind) -> std::string {
    for (const auto& i : ifaces) {
      if (!i.up || i.ipv4.empty()) continue;
      if (i.kind != kind) continue;
      if (kind == "vpn" && excluded.count(i.name)) continue;
      // Exclude gadget rndis0/ncm0 when looking for USB WAN uplink
      if (kind == "usb" &&
          (i.name.rfind("rndis", 0) == 0 || i.name.rfind("ncm", 0) == 0)) {
        continue;
      }
      return i.name;
    }
    return "";
  };

  if (mode == "interface") return find_by_name(explicit_if);
  if (mode == "wifi") return !explicit_if.empty() ? find_by_name(explicit_if) : find_by_kind("wifi");
  if (mode == "vpn") return !explicit_if.empty() ? find_by_name(explicit_if) : find_by_kind("vpn");
  if (mode == "usb") return !explicit_if.empty() ? find_by_name(explicit_if) : find_by_kind("usb");

  // auto priority: usb -> vpn -> wifi -> native ("")
  if (auto u = find_by_kind("usb"); !u.empty()) return u;
  if (auto v = find_by_kind("vpn"); !v.empty()) return v;
  if (auto w = find_by_kind("wifi"); !w.empty()) return w;
  return "";
}

bool LinuxRouting::apply_table_default(int table_id, const std::string& uplink_if) {
#ifdef __linux__
  std::string tbl = std::to_string(table_id);
  run_exec({"ip", "route", "flush", "table", tbl});
  auto r = run_exec({"ip", "route", "replace", "default", "dev", uplink_if, "table", tbl});
  if (r.exit_code != 0) {
    Logger::warn("routing", "failed to set default route dev %s table %d: %s",
                 uplink_if.c_str(), table_id, r.output.c_str());
    return false;
  }
  dirty_tables_.push_back(table_id);
  return true;
#else
  (void)table_id;
  (void)uplink_if;
  return true;
#endif
}

bool LinuxRouting::apply(const std::string& downstream_if,
                         const std::string& global_uplink,
                         const Json& pbr_config) {
  rollback();
  if (downstream_if.empty()) return true;

#ifdef __linux__
  bool any_applied = false;
  if (!global_uplink.empty()) {
    if (apply_table_default(kTableGlobal, global_uplink)) {
      auto r = run_exec({
          "ip", "rule", "add",
          "pref", std::to_string(kPrefGlobalUplink),
          "iif", downstream_if,
          "lookup", std::to_string(kTableGlobal)
      });
      if (r.exit_code == 0) {
        dirty_prefs_.push_back(kPrefGlobalUplink);
        any_applied = true;
      }
    }
  }

  // Per-Client Policy-Based Routing (Android superpower)
  if (pbr_config.get("enabled").as_bool(false)) {
    int idx = 0;
    for (const auto& rule : pbr_config.get("rules").as_array()) {
      if (idx >= 40) break;
      std::string client_ip = rule.get("client_ip").as_string("");
      std::string uplink = rule.get("uplink").as_string("");
      if (client_ip.empty() || uplink.empty()) continue;

      int tbl = kTablePbrBase + idx;
      int pref = kPrefPbrBase + idx;
      if (apply_table_default(tbl, uplink)) {
        auto r = run_exec({
            "ip", "rule", "add",
            "pref", std::to_string(pref),
            "iif", downstream_if,
            "from", client_ip,
            "lookup", std::to_string(tbl)
        });
        if (r.exit_code == 0) {
          dirty_prefs_.push_back(pref);
          ++active_pbr_count_;
          any_applied = true;
        }
      }
      ++idx;
    }
  }

  dirty_ = any_applied;
  return true;
#else
  (void)global_uplink;
  (void)pbr_config;
  return true;
#endif
}

void LinuxRouting::rollback() {
#ifdef __linux__
  for (int pref : dirty_prefs_) {
    run_exec({"ip", "rule", "del", "pref", std::to_string(pref)});
  }
  for (int tbl : dirty_tables_) {
    run_exec({"ip", "route", "flush", "table", std::to_string(tbl)});
  }
#endif
  dirty_prefs_.clear();
  dirty_tables_.clear();
  active_pbr_count_ = 0;
  dirty_ = false;
}

}  // namespace airgate
