#include "daemon/gateway_controller.hpp"
#include "common/log.hpp"
#include "daemon/linux_diagnostics.hpp"
#include "daemon/linux_power_guard.hpp"
#include "daemon/topology_builder.hpp"

#include <algorithm>
#include <set>
#include <unistd.h>

namespace airgate {

GatewayController::GatewayController(EventLoop& loop,
                                     ConfigStore& config,
                                     RpcServer& rpc)
    : loop_(loop), config_(config), rpc_(rpc), netlink_(loop) {
  start_time_ = std::time(nullptr);
}

GatewayController::~GatewayController() {
  shutdown();
}

void GatewayController::start() {
  reconcile();
}

void GatewayController::shutdown() {
  if (watching_netlink_) {
    netlink_.stop_watching();
    watching_netlink_ = false;
  }
  qos_.rollback();
  firewall_.rollback();
  routing_.rollback();
  tuning_.rollback();
  current_downstream_.clear();
  current_uplink_.clear();
}

std::vector<ClientInfo> GatewayController::collect_clients(
    const std::string& downstream_if) const {
  auto clients = netlink_.list_neighbors(downstream_if);
  const auto counters = firewall_.read_client_counters();

  std::set<std::string> blocked;
  for (const auto& b : config_.data().get("firewall").get("blocked_ips").as_array()) {
    if (b.is_string()) blocked.insert(b.as_string());
  }

  std::map<std::string, std::string> pbr_map;
  if (config_.data().get("pbr").get("enabled").as_bool(false)) {
    for (const auto& r : config_.data().get("pbr").get("rules").as_array()) {
      std::string ip = r.get("client_ip").as_string("");
      std::string up = r.get("uplink").as_string("");
      if (!ip.empty() && !up.empty()) pbr_map[ip] = up;
    }
  }

  const Json& aliases = config_.data().get("clients").get("aliases");
  for (auto& c : clients) {
    c.blocked = blocked.count(c.ip) > 0;
    if (aliases.has(c.mac)) c.alias = aliases.get(c.mac).as_string("");
    auto pit = pbr_map.find(c.ip);
    if (pit != pbr_map.end()) c.pbr_uplink = pit->second;
    auto cit = counters.find(c.ip);
    if (cit != counters.end()) {
      c.rx_bytes = cit->second.first;
      c.tx_bytes = cit->second.second;
    }
  }
  return clients;
}

void GatewayController::reconcile() {
  bool enabled = config_.data().get("enabled").as_bool(false);
  Logger::set_enabled(enabled);

  if (!enabled) {
    // Master Switch Invariant: zero listeners, zero kernel mutations when disabled.
    shutdown();
    return;
  }

  if (!watching_netlink_) {
    watching_netlink_ = netlink_.start_watching([this]() {
      reconcile();
      Json ev = Json::object();
      ev["downstream_interface"] = current_downstream_;
      ev["effective_uplink"] = current_uplink_;
      rpc_.broadcast_event("hotspot.changed", ev);
    });
  }

  auto ifaces = netlink_.list_interfaces();
  std::string cfg_down = config_.data().get("hotspot").get("downstream_interface").as_string("auto");
  current_downstream_ = netlink_.detect_downstream_interface(ifaces, cfg_down);
  current_uplink_ = routing_.resolve_uplink(config_.data(), ifaces);

  if (current_downstream_.empty()) {
    // Hotspot is currently off: roll back active data-plane rules to save power/avoid stale rules
    qos_.rollback();
    firewall_.rollback();
    routing_.rollback();
    return;
  }

  tuning_.apply(config_.data().get("gateway"));
  routing_.apply(current_downstream_, current_uplink_, config_.data().get("pbr"));
  auto clients = collect_clients(current_downstream_);
  firewall_.apply(current_downstream_, current_uplink_, config_.data(), clients);
  qos_.apply(current_downstream_, config_.data().get("qos"));
}

RpcResult GatewayController::handle_rpc(const std::string& method,
                                        const Json& params,
                                        int /*client_fd*/) {
  if (method == "system.ping") {
    Json res = Json::object();
    res["pong"] = true;
    res["version"] = "0.1.0-android";
    res["platform"] = "android";
    res["pid"] = static_cast<int64_t>(::getpid());
    res["uptime_sec"] = static_cast<int64_t>(std::time(nullptr) - start_time_);
    res["rss_kb"] = LinuxDiagnostics::current_rss_kb();
    return RpcResult::success(std::move(res));
  }

  if (method == "system.reset") {
    shutdown();
    std::string err;
    if (!config_.reset(&err)) {
      return RpcResult::failure(-32003, err);
    }
    rpc_.broadcast_event("system.reset", Json::object());
    return RpcResult::success(config_.data());
  }

  if (method == "config.get") {
    return RpcResult::success(config_.data());
  }

  if (method == "config.set") {
    std::string err;
    if (!config_.apply_patch(params, &err)) {
      return RpcResult::failure(-32602, err);
    }
    reconcile();
    Json res = config_.data();
    res["resolved_uplink"] = current_uplink_;
    Json ev = Json::object();
    ev["resolved_uplink"] = current_uplink_;
    rpc_.broadcast_event("config.changed", ev);
    return RpcResult::success(std::move(res));
  }

  if (method == "gateway.status") {
    auto ifaces = netlink_.list_interfaces();
    std::string cfg_down = config_.data().get("hotspot").get("downstream_interface").as_string("auto");
    std::string down_if = netlink_.detect_downstream_interface(ifaces, cfg_down);
    std::string up_if = routing_.resolve_uplink(config_.data(), ifaces);
    auto clients = down_if.empty() ? std::vector<ClientInfo>{} : collect_clients(down_if);

    std::string down_ip;
    for (const auto& i : ifaces) {
      if (i.name == down_if) down_ip = i.ipv4;
    }

    Json res = Json::object();
    res["enabled"] = config_.data().get("enabled").as_bool(false);
    res["platform"] = "android";
    res["hotspot_active"] = !down_if.empty();
    res["bridge_interface"] = down_if;
    res["bridge_ipv4"] = down_ip;
    res["uplink_mode"] = config_.data().get("uplink").get("mode").as_string("auto");
    res["resolved_uplink"] = up_if;
    res["effective_uplink"] = current_uplink_;
    res["clients_count"] = static_cast<int64_t>(clients.size());
    res["pbr_active_rules"] = static_cast<int64_t>(routing_.active_pbr_count());
    res["qos_active_rules"] = static_cast<int64_t>(qos_.active_rules());
    res["rss_kb"] = LinuxDiagnostics::current_rss_kb();
    return RpcResult::success(std::move(res));
  }

  if (method == "network.interfaces") {
    auto ifaces = netlink_.list_interfaces();
    Json arr = Json::array();
    for (const auto& i : ifaces) {
      Json o = Json::object();
      o["name"] = i.name;
      o["kind"] = i.kind;
      o["up"] = i.up;
      o["running"] = i.running;
      o["ipv4"] = i.ipv4;
      o["ipv6"] = i.ipv6;
      o["mac"] = i.mac;
      o["mtu"] = i.mtu;
      o["rx_bytes"] = i.rx_bytes;
      o["tx_bytes"] = i.tx_bytes;
      arr.push_back(std::move(o));
    }
    Json res = Json::object();
    res["interfaces"] = std::move(arr);
    return RpcResult::success(std::move(res));
  }

  if (method == "network.topology") {
    auto ifaces = netlink_.list_interfaces();
    std::string cfg_down = config_.data().get("hotspot").get("downstream_interface").as_string("auto");
    std::string down_if = netlink_.detect_downstream_interface(ifaces, cfg_down);
    std::string up_if = routing_.resolve_uplink(config_.data(), ifaces);
    auto clients = down_if.empty() ? std::vector<ClientInfo>{} : collect_clients(down_if);
    return RpcResult::success(
        TopologyBuilder::build(config_.data(), ifaces, down_if, up_if, clients));
  }

  if (method == "clients.list") {
    auto ifaces = netlink_.list_interfaces();
    std::string cfg_down = config_.data().get("hotspot").get("downstream_interface").as_string("auto");
    std::string down_if = netlink_.detect_downstream_interface(ifaces, cfg_down);
    auto clients = down_if.empty() ? std::vector<ClientInfo>{} : collect_clients(down_if);
    Json arr = Json::array();
    for (const auto& c : clients) {
      Json o = Json::object();
      o["ip"] = c.ip;
      o["mac"] = c.mac;
      o["iface"] = c.iface;
      o["alias"] = c.alias;
      o["reachable"] = c.reachable;
      o["blocked"] = c.blocked;
      o["pbr_uplink"] = c.pbr_uplink;
      o["rx_bytes"] = c.rx_bytes;
      o["tx_bytes"] = c.tx_bytes;
      arr.push_back(std::move(o));
    }
    Json res = Json::object();
    res["interface"] = down_if;
    res["clients"] = std::move(arr);
    return RpcResult::success(std::move(res));
  }

  if (method == "clients.block" || method == "clients.unblock") {
    std::string ip = params.get("ip").as_string("");
    if (ip.empty()) return RpcResult::failure(-32602, "missing ip");
    Json list = config_.data().get("firewall").get("blocked_ips");
    Json next = Json::array();
    bool found = false;
    for (const auto& item : list.as_array()) {
      if (item.as_string() == ip) {
        found = true;
        if (method == "clients.block") next.push_back(item);
      } else {
        next.push_back(item);
      }
    }
    if (method == "clients.block" && !found) next.push_back(ip);
    Json patch = Json::object();
    Json fw = Json::object();
    fw["blocked_ips"] = next;
    patch["firewall"] = std::move(fw);
    std::string err;
    if (!config_.apply_patch(patch, &err)) return RpcResult::failure(-32003, err);
    reconcile();
    Json res = Json::object();
    res["blocked_ips"] = next;
    rpc_.broadcast_event(method, res);
    return RpcResult::success(std::move(res));
  }

  if (method == "clients.rename") {
    std::string mac = params.get("mac").as_string("");
    std::string alias = params.get("alias").as_string("");
    if (mac.empty()) return RpcResult::failure(-32602, "missing mac");
    Json aliases = config_.data().get("clients").get("aliases");
    if (alias.empty()) {
      aliases.as_object_mut().erase(mac);
    } else {
      aliases[mac] = alias;
    }
    Json patch = Json::object();
    Json cl = Json::object();
    cl["aliases"] = std::move(aliases);
    patch["clients"] = std::move(cl);
    std::string err;
    if (!config_.apply_patch(patch, &err)) return RpcResult::failure(-32003, err);
    return RpcResult::success(config_.data().get("clients"));
  }

  // Android-native Per-Client PBR RPCs
  if (method == "pbr.set" || method == "pbr.clear") {
    Json patch = Json::object();
    Json pbr = Json::object();
    if (method == "pbr.clear") {
      pbr["enabled"] = false;
      pbr["rules"] = Json::array();
    } else {
      pbr["enabled"] = params.has("enabled") ? params.get("enabled").as_bool(true) : true;
      if (params.has("rules")) pbr["rules"] = params.get("rules");
    }
    patch["pbr"] = std::move(pbr);
    std::string err;
    if (!config_.apply_patch(patch, &err)) return RpcResult::failure(-32003, err);
    reconcile();
    return RpcResult::success(config_.data().get("pbr"));
  }

  // Android-native Per-Client QoS & Weak-Network Lab RPCs
  if (method == "qos.set" || method == "qos.clear") {
    Json patch = Json::object();
    Json qos = Json::object();
    if (method == "qos.clear") {
      qos["enabled"] = false;
      qos["rules"] = Json::array();
    } else {
      qos["enabled"] = params.has("enabled") ? params.get("enabled").as_bool(true) : true;
      if (params.has("fq_codel")) qos["fq_codel"] = params.get("fq_codel");
      if (params.has("rules")) qos["rules"] = params.get("rules");
    }
    patch["qos"] = std::move(qos);
    std::string err;
    if (!config_.apply_patch(patch, &err)) return RpcResult::failure(-32003, err);
    reconcile();
    return RpcResult::success(config_.data().get("qos"));
  }

  if (method == "gateway.tuning") {
    Json res = tuning_.inspect();
    res["config"] = config_.data().get("gateway");
    return RpcResult::success(std::move(res));
  }

  if (method == "gateway.set_tuning") {
    Json patch = Json::object();
    patch["gateway"] = params;
    std::string err;
    if (!config_.apply_patch(patch, &err)) return RpcResult::failure(-32003, err);
    reconcile();
    return RpcResult::success(tuning_.inspect());
  }

  if (method == "pf.states" || method == "conntrack.states") {
    std::string ip = params.get("ip").as_string("");
    std::string proto = params.get("proto").as_string("");
    int limit = static_cast<int>(params.get("limit").as_int(200));
    auto states = firewall_.read_conntrack(ip, proto, limit);
    Json arr = Json::array();
    for (const auto& s : states) {
      Json o = Json::object();
      o["proto"] = s.proto;
      o["state"] = s.state;
      o["src_ip"] = s.src_ip;
      o["src_port"] = s.src_port;
      o["dst_ip"] = s.dst_ip;
      o["dst_port"] = s.dst_port;
      o["orig_bytes"] = s.orig_bytes;
      o["reply_bytes"] = s.reply_bytes;
      arr.push_back(std::move(o));
    }
    Json res = Json::object();
    res["count"] = static_cast<int64_t>(arr.as_array().size());
    res["states"] = std::move(arr);
    return RpcResult::success(std::move(res));
  }

  if (method == "network.probe") {
    std::string host = params.get("host").as_string("223.5.5.5");
    int port = static_cast<int>(params.get("port").as_int(443));
    std::string iface = params.get("interface").as_string("");
    int timeout_ms = static_cast<int>(params.get("timeout_ms").as_int(2000));
    return RpcResult::success(LinuxDiagnostics::tcp_probe(host, port, iface, timeout_ms));
  }

  if (method == "network.wol") {
    std::string mac = params.get("mac").as_string("");
    std::string bcast = params.get("broadcast").as_string("255.255.255.255");
    int port = static_cast<int>(params.get("port").as_int(9));
    return RpcResult::success(LinuxDiagnostics::send_wol(mac, bcast, port));
  }

  if (method == "power.status") {
    return RpcResult::success(LinuxPowerGuard::read_power_state(config_.data().get("power")));
  }

  if (method == "power.set") {
    Json patch = Json::object();
    patch["power"] = params;
    std::string err;
    if (!config_.apply_patch(patch, &err)) return RpcResult::failure(-32003, err);
    return RpcResult::success(LinuxPowerGuard::read_power_state(config_.data().get("power")));
  }

  return RpcResult::failure(-32601, "Method not found: " + method);
}

}  // namespace airgate
