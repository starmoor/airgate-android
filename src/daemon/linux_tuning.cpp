#include "daemon/linux_tuning.hpp"

#include <fstream>

namespace airgate {

std::string LinuxTuning::read_sysctl(const std::string& path) {
  std::ifstream f(path);
  std::string val;
  if (f.is_open()) std::getline(f, val);
  return val;
}

bool LinuxTuning::write_sysctl(const std::string& path, const std::string& value) {
#ifdef __linux__
  if (originals_.find(path) == originals_.end()) {
    std::string orig = read_sysctl(path);
    if (!orig.empty()) originals_[path] = orig;
  }
  std::ofstream f(path);
  if (!f.is_open()) return false;
  f << value << "\n";
  return f.good();
#else
  (void)path;
  (void)value;
  return true;
#endif
}

bool LinuxTuning::apply(const Json& gw) {
  // Always ensure IPv4 forwarding is enabled when AirGate is active
  write_sysctl("/proc/sys/net/ipv4/ip_forward", "1");

  std::string cc = gw.get("tcp_cc").as_string("");
  if (!cc.empty()) {
    write_sysctl("/proc/sys/net/ipv4/tcp_congestion_control", cc);
  }
  int ecn = static_cast<int>(gw.get("tcp_ecn").as_int(-1));
  if (ecn >= 0) {
    write_sysctl("/proc/sys/net/ipv4/tcp_ecn", std::to_string(ecn));
  }
  int tfo = static_cast<int>(gw.get("tcp_fastopen").as_int(-1));
  if (tfo >= 0) {
    write_sysctl("/proc/sys/net/ipv4/tcp_fastopen", std::to_string(tfo));
  }
  int64_t rmem = gw.get("rmem_max").as_int(0);
  if (rmem > 0) {
    write_sysctl("/proc/sys/net/core/rmem_max", std::to_string(rmem));
  }
  int64_t wmem = gw.get("wmem_max").as_int(0);
  if (wmem > 0) {
    write_sysctl("/proc/sys/net/core/wmem_max", std::to_string(wmem));
  }
  return true;
}

void LinuxTuning::rollback() {
#ifdef __linux__
  for (const auto& kv : originals_) {
    std::ofstream f(kv.first);
    if (f.is_open()) f << kv.second << "\n";
  }
#endif
  originals_.clear();
}

Json LinuxTuning::inspect() const {
  Json out = Json::object();
#ifdef __linux__
  out["ip_forward"] = read_sysctl("/proc/sys/net/ipv4/ip_forward");
  out["ip6_forwarding"] = read_sysctl("/proc/sys/net/ipv6/conf/all/forwarding");
  out["tcp_congestion_control"] = read_sysctl("/proc/sys/net/ipv4/tcp_congestion_control");
  out["tcp_available_congestion_control"] =
      read_sysctl("/proc/sys/net/ipv4/tcp_available_congestion_control");
  out["tcp_ecn"] = read_sysctl("/proc/sys/net/ipv4/tcp_ecn");
  out["tcp_fastopen"] = read_sysctl("/proc/sys/net/ipv4/tcp_fastopen");
  out["rmem_max"] = read_sysctl("/proc/sys/net/core/rmem_max");
  out["wmem_max"] = read_sysctl("/proc/sys/net/core/wmem_max");
#else
  out["platform"] = "host_sim";
#endif
  out["dirty_keys"] = static_cast<int64_t>(originals_.size());
  return out;
}

}  // namespace airgate
