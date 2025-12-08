#pragma once

#include "daemon/event_loop.hpp"
#include "daemon/net_driver.hpp"

#include <functional>
#include <vector>

namespace airgate {

class LinuxNetlink {
 public:
  using ChangeCallback = std::function<void()>;

  explicit LinuxNetlink(EventLoop& loop);
  ~LinuxNetlink();

  // Register NETLINK_ROUTE multicast listener (zero polling).
  // Only called when AirGate is enabled.
  bool start_watching(ChangeCallback cb);
  void stop_watching();

  // On-demand enumeration (no background timers).
  std::vector<NetInterface> list_interfaces() const;
  std::vector<ClientInfo> list_neighbors(const std::string& filter_iface = "") const;

  // Detect active hotspot/tethering downstream interface (ap0, wlan1, swlan0, rndis0, etc.)
  std::string detect_downstream_interface(const std::vector<NetInterface>& ifaces,
                                          const std::string& configured) const;

 private:
  void on_netlink_readable(int fd, uint32_t events);

  EventLoop& loop_;
  int nl_fd_ = -1;
  ChangeCallback cb_;
};

}  // namespace airgate
