#pragma once

#include "common/json.hpp"

#include <map>
#include <string>

namespace airgate {

// On-demand Android RF telemetry, SoftAP / Wi-Fi Direct control,
// static route/ARP management, and interface MAC override with dirty-tracked rollback.
// Zero background timers or polling.
class LinuxRadioAndNetConfig {
 public:
  // On-demand Wi-Fi & Cellular RF telemetry
  static Json wifi_radio(const std::string& iface = "wlan0");
  static Json wifi_scan(const std::string& iface = "wlan0");
  static Json cellular_radio();

  // Hotspot & Android Wi-Fi Direct P2P repeater fallback
  static Json hotspot_set(bool enabled);
  static Json hotspot_wireless(const Json& config, const std::string& downstream_if);
  static Json hotspot_p2p_repeater(bool enabled);

  // Persistent static routes / static ARP / MAC override
  bool apply_persistent_netconfig(const Json& config);
  void rollback();

  Json set_mac(const std::string& iface, const std::string& mac);
  Json restore_mac(const std::string& iface);

 private:
  std::map<std::string, std::string> orig_macs_;
  bool routes_dirty_ = false;
};

}  // namespace airgate
