#pragma once

#include "common/config.hpp"
#include "daemon/event_loop.hpp"
#include "daemon/linux_capture.hpp"
#include "daemon/linux_firewall.hpp"
#include "daemon/linux_lan_services.hpp"
#include "daemon/linux_netlink.hpp"
#include "daemon/linux_qos.hpp"
#include "daemon/linux_radio.hpp"
#include "daemon/linux_routing.hpp"
#include "daemon/linux_tuning.hpp"
#include "daemon/rpc_server.hpp"

#include <ctime>
#include <string>

namespace airgate {

class GatewayController {
 public:
  GatewayController(EventLoop& loop, ConfigStore& config, RpcServer& rpc,
                    std::string capture_dir = "/data/adb/airgate/captures");
  ~GatewayController();

  // Initialize from loaded config; obeys Master Switch invariants (cold standby if disabled).
  void start();
  void shutdown();

  // Reconcile kernel state with current config & live interfaces.
  void reconcile();

  // Dispatch JSON-RPC 2.0 request.
  RpcResult handle_rpc(const std::string& method, const Json& params, int client_fd);

 private:
  std::vector<ClientInfo> collect_clients(const std::string& downstream_if) const;

  ConfigStore& config_;
  RpcServer& rpc_;

  LinuxNetlink netlink_;
  LinuxRouting routing_;
  LinuxFirewall firewall_;
  LinuxQos qos_;
  LinuxTuning tuning_;
  LinuxCapture capture_;
  LinuxLanServices lan_services_;
  LinuxRadioAndNetConfig radio_netcfg_;

  std::time_t start_time_ = 0;
  std::string current_downstream_;
  std::string current_uplink_;
  bool watching_netlink_ = false;
};

}  // namespace airgate
