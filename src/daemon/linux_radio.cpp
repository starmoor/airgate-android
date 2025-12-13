#include "daemon/linux_radio.hpp"
#include "daemon/net_driver.hpp"

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <map>
#include <sstream>

namespace airgate {

namespace {
std::string trim(const std::string& s) {
  size_t b = s.find_first_not_of(" \t\r\n");
  if (b == std::string::npos) return "";
  size_t e = s.find_last_not_of(" \t\r\n");
  return s.substr(b, e - b + 1);
}

int freq_to_channel(int freq) {
  if (freq == 2484) return 14;
  if (freq >= 2412 && freq <= 2472) return (freq - 2407) / 5;
  if (freq >= 5180 && freq <= 5885) return (freq - 5000) / 5;
  if (freq >= 5955 && freq <= 7115) return (freq - 5950) / 5;
  return 0;
}

std::string random_local_mac() {
  unsigned int seed = static_cast<unsigned int>(std::time(nullptr)) ^ 0xA1B2C3D4u;
  uint8_t b[6];
  for (int i = 0; i < 6; ++i) {
    seed = seed * 1103515245u + 12345u;
    b[i] = static_cast<uint8_t>((seed >> 16) & 0xFF);
  }
  b[0] = static_cast<uint8_t>((b[0] | 0x02) & 0xFE);  // Locally administered, unicast
  char buf[24];
  std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                b[0], b[1], b[2], b[3], b[4], b[5]);
  return buf;
}
}  // namespace

Json LinuxRadioAndNetConfig::wifi_radio(const std::string& iface) {
  Json out = Json::object();
  out["interface"] = iface;
  out["connected"] = false;
#ifdef __linux__
  auto res = run_exec({"iw", "dev", iface, "link"});
  if (res.exit_code == 0 && res.output.find("Not connected") == std::string::npos) {
    out["connected"] = true;
    std::istringstream iss(res.output);
    std::string line;
    while (std::getline(iss, line)) {
      std::string t = trim(line);
      if (t.rfind("Connected to ", 0) == 0) {
        out["bssid"] = t.substr(13, 17);
      } else if (t.rfind("SSID:", 0) == 0) {
        out["ssid"] = trim(t.substr(5));
      } else if (t.rfind("freq:", 0) == 0) {
        int freq = std::atoi(trim(t.substr(5)).c_str());
        out["freq_mhz"] = freq;
        out["channel"] = freq_to_channel(freq);
        out["band"] = freq >= 5900 ? "6GHz" : (freq >= 5000 ? "5GHz" : "2.4GHz");
      } else if (t.rfind("signal:", 0) == 0) {
        out["rssi_dbm"] = std::atoi(trim(t.substr(7)).c_str());
      } else if (t.rfind("tx bitrate:", 0) == 0) {
        out["tx_bitrate"] = trim(t.substr(11));
      } else if (t.rfind("rx bitrate:", 0) == 0) {
        out["rx_bitrate"] = trim(t.substr(11));
      }
    }
  } else {
    // Fallback to /proc/net/wireless if iw is unavailable
    std::ifstream f("/proc/net/wireless");
    std::string line;
    while (std::getline(f, line)) {
      if (line.find(iface + ":") != std::string::npos) {
        out["connected"] = true;
        out["raw_wireless"] = trim(line);
      }
    }
  }
#else
  out["platform"] = "host_sim";
#endif
  return out;
}

Json LinuxRadioAndNetConfig::wifi_scan(const std::string& iface) {
  Json out = Json::object();
  out["interface"] = iface;
  Json networks = Json::array();
  std::map<int, int> channel_counts;

#ifdef __linux__
  auto res = run_exec({"iw", "dev", iface, "scan"});
  if (res.exit_code == 0) {
    std::istringstream iss(res.output);
    std::string line;
    Json cur;
    bool in_bss = false;
    auto flush_bss = [&]() {
      if (in_bss) {
        int ch = static_cast<int>(cur.get("channel").as_int(0));
        if (ch > 0) channel_counts[ch]++;
        networks.push_back(std::move(cur));
      }
    };
    while (std::getline(iss, line)) {
      if (line.rfind("BSS ", 0) == 0) {
        flush_bss();
        cur = Json::object();
        cur["bssid"] = line.substr(4, 17);
        in_bss = true;
        continue;
      }
      if (!in_bss) continue;
      std::string t = trim(line);
      if (t.rfind("freq:", 0) == 0) {
        int f = std::atoi(trim(t.substr(5)).c_str());
        cur["freq_mhz"] = f;
        cur["channel"] = freq_to_channel(f);
      } else if (t.rfind("signal:", 0) == 0) {
        cur["rssi_dbm"] = std::atof(trim(t.substr(7)).c_str());
      } else if (t.rfind("SSID:", 0) == 0) {
        cur["ssid"] = trim(t.substr(5));
      }
    }
    flush_bss();
  }
#endif

  Json channels = Json::array();
  for (const auto& kv : channel_counts) {
    Json c = Json::object();
    c["channel"] = kv.first;
    c["ap_count"] = kv.second;
    channels.push_back(std::move(c));
  }
  out["count"] = static_cast<int64_t>(networks.as_array().size());
  out["networks"] = std::move(networks);
  out["channels"] = std::move(channels);
  return out;
}

Json LinuxRadioAndNetConfig::cellular_radio() {
  Json out = Json::object();
  out["available"] = false;
#ifdef __linux__
  auto res = run_exec({"dumpsys", "telephony.registry"});
  if (res.exit_code == 0 && !res.output.empty()) {
    out["available"] = true;
    std::istringstream iss(res.output);
    std::string line;
    while (std::getline(iss, line)) {
      std::string t = trim(line);
      if (t.find("mSignalStrength=") != std::string::npos && !out.has("signal_raw")) {
        out["signal_raw"] = t.substr(0, std::min<size_t>(t.size(), 256));
      } else if (t.find("mServiceState=") != std::string::npos && !out.has("service_state_raw")) {
        out["service_state_raw"] = t.substr(0, std::min<size_t>(t.size(), 256));
      }
    }
  }
#else
  out["platform"] = "host_sim";
#endif
  return out;
}

Json LinuxRadioAndNetConfig::hotspot_set(bool enabled) {
  Json out = Json::object();
  out["enabled"] = enabled;
#ifdef __linux__
  auto r = run_exec({"cmd", "wifi", enabled ? "start-softap" : "stop-softap"});
  if (r.exit_code != 0) {
    r = run_exec({"cmd", "connectivity", "tether", "wifi", enabled ? "start" : "stop"});
  }
  out["ok"] = (r.exit_code == 0);
  if (r.exit_code != 0) out["detail"] = r.output;
#else
  out["ok"] = true;
#endif
  return out;
}

Json LinuxRadioAndNetConfig::hotspot_wireless(const Json& config,
                                              const std::string& downstream_if) {
  Json out = Json::object();
  out["downstream_interface"] = downstream_if;
  out["ap_isolation"] = config.get("hotspot").get("ap_isolation").as_bool(false);
  out["auto_off_idle_sec"] = config.get("hotspot").get("auto_off_idle_sec").as_int(0);
  out["p2p_repeater_supported"] = true;
  return out;
}

Json LinuxRadioAndNetConfig::hotspot_p2p_repeater(bool enabled) {
  Json out = Json::object();
  out["enabled"] = enabled;
  out["mode"] = "wifi_direct_p2p_go";
#ifdef __linux__
  // Uses wpa_cli p2p_group_add / p2p_group_remove for older single-radio chips
  auto r = enabled ? run_exec({"wpa_cli", "-i", "p2p0", "p2p_group_add"})
                   : run_exec({"wpa_cli", "-i", "p2p0", "p2p_group_remove", "p2p-p2p0-0"});
  out["ok"] = (r.exit_code == 0);
  if (r.exit_code != 0) out["detail"] = r.output;
#else
  out["ok"] = true;
#endif
  return out;
}

bool LinuxRadioAndNetConfig::apply_persistent_netconfig(const Json& config) {
#ifdef __linux__
  const Json& net = config.get("network");
  for (const auto& r : net.get("static_routes").as_array()) {
    std::string dst = r.get("dst").as_string("");
    std::string gw = r.get("gateway").as_string("");
    std::string dev = r.get("interface").as_string("");
    if (dst.empty()) continue;
    std::vector<std::string> cmd = {"ip", "route", "replace", dst};
    if (!gw.empty()) { cmd.push_back("via"); cmd.push_back(gw); }
    if (!dev.empty()) { cmd.push_back("dev"); cmd.push_back(dev); }
    if (run_exec(cmd).exit_code == 0) routes_dirty_ = true;
  }
  for (const auto& a : net.get("static_arp").as_array()) {
    std::string ip = a.get("ip").as_string("");
    std::string mac = a.get("mac").as_string("");
    std::string dev = a.get("interface").as_string("");
    if (ip.empty() || mac.empty() || dev.empty()) continue;
    run_exec({"ip", "neigh", "replace", ip, "lladdr", mac, "nud", "permanent", "dev", dev});
  }
#else
  (void)config;
#endif
  return true;
}

Json LinuxRadioAndNetConfig::set_mac(const std::string& iface, const std::string& mac) {
  std::string target_mac = (mac == "random") ? random_local_mac() : mac;
  Json out = Json::object();
  out["interface"] = iface;
  out["mac"] = target_mac;
#ifdef __linux__
  if (orig_macs_.find(iface) == orig_macs_.end()) {
    std::ifstream f("/sys/class/net/" + iface + "/address");
    std::string orig;
    if (f.is_open()) std::getline(f, orig);
    if (!orig.empty()) orig_macs_[iface] = orig;
  }
  run_exec({"ip", "link", "set", "dev", iface, "down"});
  auto r = run_exec({"ip", "link", "set", "dev", iface, "address", target_mac});
  run_exec({"ip", "link", "set", "dev", iface, "up"});
  out["ok"] = (r.exit_code == 0);
  if (r.exit_code != 0) out["error"] = r.output;
#else
  out["ok"] = true;
#endif
  return out;
}

Json LinuxRadioAndNetConfig::restore_mac(const std::string& iface) {
  Json out = Json::object();
  out["interface"] = iface;
  auto it = orig_macs_.find(iface);
  if (it == orig_macs_.end()) {
    out["ok"] = true;
    out["restored"] = false;
    return out;
  }
#ifdef __linux__
  run_exec({"ip", "link", "set", "dev", iface, "down"});
  auto r = run_exec({"ip", "link", "set", "dev", iface, "address", it->second});
  run_exec({"ip", "link", "set", "dev", iface, "up"});
  out["ok"] = (r.exit_code == 0);
  out["mac"] = it->second;
#else
  out["ok"] = true;
#endif
  orig_macs_.erase(it);
  out["restored"] = true;
  return out;
}

void LinuxRadioAndNetConfig::rollback() {
  std::vector<std::string> ifaces;
  for (const auto& kv : orig_macs_) ifaces.push_back(kv.first);
  for (const auto& i : ifaces) restore_mac(i);
  routes_dirty_ = false;
}

}  // namespace airgate
