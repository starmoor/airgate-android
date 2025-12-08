#include "daemon/linux_power_guard.hpp"

#include <fstream>
#include <string>

namespace airgate {

namespace {
std::string read_first_line(const char* path) {
  std::ifstream f(path);
  std::string s;
  if (f.is_open()) std::getline(f, s);
  return s;
}
}  // namespace

Json LinuxPowerGuard::read_power_state(const Json& power_config) {
  Json out = Json::object();
  std::string mode = power_config.get("mode").as_string("system");
  int threshold = static_cast<int>(power_config.get("low_battery_threshold").as_int(15));
  out["mode"] = mode;
  out["low_battery_threshold"] = threshold;
  out["pause_heavy_on_lpm"] = power_config.get("pause_heavy_on_lpm").as_bool(true);

#ifdef __linux__
  std::string cap_s = read_first_line("/sys/class/power_supply/battery/capacity");
  std::string status = read_first_line("/sys/class/power_supply/battery/status");
  std::string temp_s = read_first_line("/sys/class/power_supply/battery/temp");

  int capacity = cap_s.empty() ? -1 : std::atoi(cap_s.c_str());
  bool charging = (status == "Charging" || status == "Full");
  double temp_c = temp_s.empty() ? 0.0 : (std::atoi(temp_s.c_str()) / 10.0);

  out["battery_pct"] = capacity;
  out["status"] = status.empty() ? "Unknown" : status;
  out["charging"] = charging;
  out["temp_c"] = temp_c;
  out["guard_triggered"] =
      (mode == "custom" && capacity >= 0 && !charging && capacity <= threshold);
#else
  out["battery_pct"] = -1;
  out["status"] = "Host";
  out["charging"] = true;
  out["temp_c"] = 0.0;
  out["guard_triggered"] = false;
#endif
  return out;
}

}  // namespace airgate
