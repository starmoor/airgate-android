#include "daemon/linux_qos.hpp"
#include "daemon/net_driver.hpp"

namespace airgate {

bool LinuxQos::apply(const std::string& downstream_if, const Json& qos_config) {
  rollback();
  if (downstream_if.empty() || !qos_config.get("enabled").as_bool(false)) {
    return true;
  }

#ifdef __linux__
  // Install root HTB qdisc 1: with default class 1:999 (unthrottled)
  run_exec({"tc", "qdisc", "del", "dev", downstream_if, "root"});
  auto r = run_exec({"tc", "qdisc", "add", "dev", downstream_if, "root",
                     "handle", "1:", "htb", "default", "999"});
  if (r.exit_code != 0) {
    return false;
  }
  shaped_iface_ = downstream_if;
  dirty_ = true;

  // Default high-ceiling class + optional fq_codel to eliminate bufferbloat
  run_exec({"tc", "class", "add", "dev", downstream_if, "parent", "1:",
            "classid", "1:999", "htb", "rate", "1000mbit", "ceil", "1000mbit"});
  if (qos_config.get("fq_codel").as_bool(true)) {
    run_exec({"tc", "qdisc", "add", "dev", downstream_if, "parent", "1:999",
              "handle", "999:", "fq_codel"});
  }

  int idx = 10;
  for (const auto& rule : qos_config.get("rules").as_array()) {
    if (idx >= 250) break;
    std::string ip = rule.get("client_ip").as_string("");
    if (ip.empty()) continue;

    int down_kbps = static_cast<int>(rule.get("down_kbps").as_int(0));
    int delay_ms = static_cast<int>(rule.get("delay_ms").as_int(0));
    int jitter_ms = static_cast<int>(rule.get("jitter_ms").as_int(0));
    double loss_pct = rule.get("loss_pct").as_double(0.0);

    std::string class_id = "1:" + std::to_string(idx);
    std::string leaf_id = std::to_string(idx) + ":";
    std::string rate = down_kbps > 0 ? (std::to_string(down_kbps) + "kbit") : "1000mbit";

    run_exec({"tc", "class", "add", "dev", downstream_if, "parent", "1:",
              "classid", class_id, "htb", "rate", rate, "ceil", rate});

    // Attach netem if weak-network simulation is configured, else fq_codel
    if (delay_ms > 0 || loss_pct > 0.0) {
      std::vector<std::string> netem = {
          "tc", "qdisc", "add", "dev", downstream_if, "parent", class_id,
          "handle", leaf_id, "netem"
      };
      if (delay_ms > 0) {
        netem.push_back("delay");
        netem.push_back(std::to_string(delay_ms) + "ms");
        if (jitter_ms > 0) netem.push_back(std::to_string(jitter_ms) + "ms");
      }
      if (loss_pct > 0.0) {
        netem.push_back("loss");
        netem.push_back(std::to_string(loss_pct) + "%");
      }
      run_exec(netem);
    } else if (qos_config.get("fq_codel").as_bool(true)) {
      run_exec({"tc", "qdisc", "add", "dev", downstream_if, "parent", class_id,
                "handle", leaf_id, "fq_codel"});
    }

    // Match downstream traffic destined to client IP
    run_exec({"tc", "filter", "add", "dev", downstream_if, "protocol", "ip",
              "parent", "1:", "prio", "1", "u32",
              "match", "ip", "dst", ip + "/32", "flowid", class_id});
    ++active_rules_;
    ++idx;
  }
  return true;
#else
  (void)downstream_if;
  (void)qos_config;
  return true;
#endif
}

void LinuxQos::rollback() {
  if (!dirty_) return;
#ifdef __linux__
  if (!shaped_iface_.empty()) {
    run_exec({"tc", "qdisc", "del", "dev", shaped_iface_, "root"});
  }
#endif
  shaped_iface_.clear();
  active_rules_ = 0;
  dirty_ = false;
}

}  // namespace airgate
