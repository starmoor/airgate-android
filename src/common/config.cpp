#include "common/config.hpp"

#include <cstdio>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace airgate {

Json ConfigStore::default_config() {
  Json cfg = Json::object();
  cfg["version"] = 1;
  cfg["enabled"] = false;  // Safe cold standby until explicitly enabled

  Json uplink = Json::object();
  uplink["mode"] = "auto";  // native | wifi | vpn | usb | interface | auto
  uplink["interface"] = "";
  uplink["allow_offline_cellular"] = true;
  uplink["failover_enabled"] = false;
  uplink["fallback_interface"] = "";
  uplink["excluded_tuns"] = Json::array();
  cfg["uplink"] = std::move(uplink);

  Json hotspot = Json::object();
  hotspot["downstream_interface"] = "auto";
  hotspot["ap_isolation"] = false;
  hotspot["auto_off_idle_sec"] = 0;
  cfg["hotspot"] = std::move(hotspot);

  // Android-native Per-Client Policy-Based Routing (PBR)
  // Each entry: { "client_ip": "192.168.43.10", "uplink": "tun0" | "wlan0" | "rmnet_data0" }
  Json pbr = Json::object();
  pbr["enabled"] = false;
  pbr["rules"] = Json::array();
  cfg["pbr"] = std::move(pbr);

  // Android-native Per-Client QoS & Weak-Network Lab (tc HTB + fq_codel + netem)
  // Each entry: { "client_ip": "...", "down_kbps": 5000, "up_kbps": 2000, "delay_ms": 0, "jitter_ms": 0, "loss_pct": 0.0 }
  Json qos = Json::object();
  qos["enabled"] = false;
  qos["fq_codel"] = true;
  qos["rules"] = Json::array();
  cfg["qos"] = std::move(qos);

  Json firewall = Json::object();
  firewall["blocked_ips"] = Json::array();
  cfg["firewall"] = std::move(firewall);

  Json redirect = Json::object();
  redirect["enabled"] = false;
  redirect["rules"] = Json::array();
  cfg["redirect"] = std::move(redirect);

  Json dns_override = Json::object();
  dns_override["enabled"] = false;
  dns_override["server"] = "";
  dns_override["port"] = 53;
  cfg["dns_override"] = std::move(dns_override);

  cfg["port_forwards"] = Json::array();

  Json clients = Json::object();
  clients["aliases"] = Json::object();
  cfg["clients"] = std::move(clients);

  // Linux kernel gateway tuning
  Json gateway = Json::object();
  gateway["ttl_fix"] = 0;          // 0 = off, 65 = carrier hotspot TTL spoof
  gateway["tcp_mss_clamp"] = true; // PMTU clamping on forwarded traffic
  gateway["tcp_cc"] = "";          // "" = system default, "bbr" | "cubic"
  gateway["tcp_ecn"] = -1;         // -1 = system default, 0/1/2
  gateway["tcp_fastopen"] = -1;    // -1 = system default, 0..3
  gateway["rmem_max"] = 0;         // 0 = system default
  gateway["wmem_max"] = 0;         // 0 = system default
  cfg["gateway"] = std::move(gateway);

  Json usb_wan = Json::object();
  usb_wan["enabled"] = false;
  usb_wan["mode"] = "nat";  // nat | bridge
  cfg["usb_wan"] = std::move(usb_wan);

  Json power = Json::object();
  power["mode"] = "system";  // system | custom
  power["low_battery_threshold"] = 15;
  power["pause_heavy_on_lpm"] = true;
  cfg["power"] = std::move(power);

  Json local_dns = Json::object();
  local_dns["enabled"] = false;
  local_dns["domain"] = "lan";
  local_dns["listen_port"] = 5354;
  local_dns["upstream"] = "223.5.5.5";
  local_dns["hosts"] = Json::object();
  cfg["local_dns"] = std::move(local_dns);

  Json natpmp = Json::object();
  natpmp["enabled"] = false;
  cfg["natpmp"] = std::move(natpmp);

  Json network = Json::object();
  network["mdns_reflector_enabled"] = false;
  network["static_routes"] = Json::array();
  network["static_arp"] = Json::array();
  cfg["network"] = std::move(network);

  Json telemetry = Json::object();
  telemetry["enabled"] = false;
  cfg["telemetry"] = std::move(telemetry);

  return cfg;
}

Json ConfigStore::merge(const Json& base, const Json& patch) {
  if (!base.is_object() || !patch.is_object()) {
    return patch;
  }
  Json result = base;
  for (const auto& kv : patch.as_object()) {
    if (result.has(kv.first) && result.get(kv.first).is_object() && kv.second.is_object()) {
      result[kv.first] = merge(result.get(kv.first), kv.second);
    } else {
      result[kv.first] = kv.second;
    }
  }
  return result;
}

ConfigStore::ConfigStore(std::string path)
    : path_(std::move(path)), data_(default_config()) {}

bool ConfigStore::load() {
  data_ = default_config();
  std::ifstream ifs(path_);
  if (!ifs.is_open()) {
    return false;
  }
  std::ostringstream ss;
  ss << ifs.rdbuf();
  Json parsed;
  if (!Json::parse(ss.str(), parsed) || !parsed.is_object()) {
    return false;
  }
  data_ = merge(data_, parsed);
  return true;
}

bool ConfigStore::save(std::string* err) const {
  std::string tmp_path = path_ + ".tmp";
  int fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) {
    if (err) *err = "failed to open temp config file for writing";
    return false;
  }
  std::string serialized = data_.dump(2);
  serialized.push_back('\n');
  size_t total = 0;
  while (total < serialized.size()) {
    ssize_t n = ::write(fd, serialized.data() + total, serialized.size() - total);
    if (n <= 0) {
      ::close(fd);
      ::unlink(tmp_path.c_str());
      if (err) *err = "failed to write config file";
      return false;
    }
    total += static_cast<size_t>(n);
  }
  ::fsync(fd);
  ::close(fd);
  if (::rename(tmp_path.c_str(), path_.c_str()) != 0) {
    ::unlink(tmp_path.c_str());
    if (err) *err = "failed to atomically replace config file";
    return false;
  }
  return true;
}

bool ConfigStore::reset(std::string* err) {
  data_ = default_config();
  return save(err);
}

bool ConfigStore::apply_patch(const Json& patch, std::string* err) {
  if (!patch.is_object()) {
    if (err) *err = "config patch must be a JSON object";
    return false;
  }
  data_ = merge(data_, patch);
  return save(err);
}

}  // namespace airgate
