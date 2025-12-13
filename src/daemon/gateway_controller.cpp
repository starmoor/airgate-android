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
                                     RpcServer& rpc,
                                     std::string capture_dir)
    : config_(config),
      rpc_(rpc),
      netlink_(loop),
      capture_(loop, std::move(capture_dir)),
      lan_services_(loop) {
  start_time_ = std::time(nullptr);
  capture_.set_event_callback([this](const std::string& type, const Json& data) {
    rpc_.broadcast_event(type, data);
  });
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
  capture_.stop_all();
  lan_services_.stop_all();
  qos_.rollback();
  firewall_.rollback();
  routing_.rollback();
  tuning_.rollback();
  radio_netcfg_.rollback();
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
    shutdown();
    return;
  }

  // PowerGuard check: pause heavy modules if custom threshold triggered
  Json pwr = LinuxPowerGuard::read_power_state(config_.data().get("power"));
  if (pwr.get("guard_triggered").as_bool(false) &&
      pwr.get("pause_heavy_on_lpm").as_bool(true)) {
    capture_.stop_all();
    lan_services_.stop_all();
    rpc_.broadcast_event("power.guard_triggered", pwr);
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

  radio_netcfg_.apply_persistent_netconfig(config_.data());

  if (current_downstream_.empty()) {
    lan_services_.stop_all();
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
  lan_services_.reconcile(config_.data(), current_downstream_, current_uplink_);
}

RpcResult GatewayController::handle_rpc(const std::string& method,
                                        const Json& params,
                                        int client_fd) {
  if (method == "system.ping") {
    Json res = Json::object();
    res["pong"] = true;
    res["version"] = "0.2.0-android";
    res["platform"] = "android";
    res["pid"] = static_cast<int64_t>(::getpid());
    res["uptime_sec"] = static_cast<int64_t>(std::time(nullptr) - start_time_);
    res["rss_kb"] = LinuxDiagnostics::current_rss_kb();
    return RpcResult::success(std::move(res));
  }

  if (method == "system.reset") {
    shutdown();
    std::string err;
    if (!config_.reset(&err)) return RpcResult::failure(-32003, err);
    rpc_.broadcast_event("system.reset", Json::object());
    return RpcResult::success(config_.data());
  }

  if (method == "config.get") {
    return RpcResult::success(config_.data());
  }

  if (method == "config.set") {
    std::string err;
    if (!config_.apply_patch(params, &err)) return RpcResult::failure(-32602, err);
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
    res["capture_active"] = capture_.capture_status().get("active").as_bool(false);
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
    if (alias.empty()) aliases.as_object_mut().erase(mac);
    else aliases[mac] = alias;
    Json patch = Json::object();
    Json cl = Json::object();
    cl["aliases"] = std::move(aliases);
    patch["clients"] = std::move(cl);
    std::string err;
    if (!config_.apply_patch(patch, &err)) return RpcResult::failure(-32003, err);
    return RpcResult::success(config_.data().get("clients"));
  }

  // Android PBR & QoS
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

  // Redirect / DNS override / DNAT Port Forward
  if (method == "redirect.set" || method == "redirect.clear") {
    Json patch = Json::object();
    Json r = Json::object();
    r["enabled"] = (method == "redirect.set");
    r["rules"] = (method == "redirect.set" && params.has("rules")) ? params.get("rules") : Json::array();
    patch["redirect"] = std::move(r);
    std::string err;
    if (!config_.apply_patch(patch, &err)) return RpcResult::failure(-32003, err);
    reconcile();
    return RpcResult::success(config_.data().get("redirect"));
  }

  if (method == "dns_override.set" || method == "dns_override.clear") {
    Json patch = Json::object();
    Json d = Json::object();
    d["enabled"] = (method == "dns_override.set");
    d["server"] = (method == "dns_override.set") ? params.get("server").as_string("") : "";
    d["port"] = (method == "dns_override.set") ? params.get("port").as_int(53) : 53;
    patch["dns_override"] = std::move(d);
    std::string err;
    if (!config_.apply_patch(patch, &err)) return RpcResult::failure(-32003, err);
    reconcile();
    return RpcResult::success(config_.data().get("dns_override"));
  }

  if (method == "forward.set" || method == "forward.clear") {
    Json patch = Json::object();
    patch["port_forwards"] = (method == "forward.set" && params.has("rules"))
                                 ? params.get("rules")
                                 : Json::array();
    std::string err;
    if (!config_.apply_patch(patch, &err)) return RpcResult::failure(-32003, err);
    reconcile();
    return RpcResult::success(config_.data().get("port_forwards"));
  }

  // Packet Capture & DNS/TLS SNI Snooping
  if (method == "capture.start") {
    std::string iface = params.get("interface").as_string(current_downstream_);
    int timeout = static_cast<int>(params.get("timeout_sec").as_int(60));
    int64_t max_b = params.get("max_bytes").as_int(20 * 1024 * 1024);
    std::string out_p = params.get("output_path").as_string("");
    return RpcResult::success(capture_.start_file_capture(iface, timeout, max_b, out_p));
  }
  if (method == "capture.stop") return RpcResult::success(capture_.stop_file_capture());
  if (method == "capture.status") return RpcResult::success(capture_.capture_status());
  if (method == "capture.files") return RpcResult::success(capture_.list_capture_files());
  if (method == "capture.delete") {
    return RpcResult::success(capture_.delete_capture_file(params.get("name").as_string("")));
  }
  if (method == "capture.stream") {
    std::string iface = params.get("interface").as_string(current_downstream_);
    int snaplen = static_cast<int>(params.get("snaplen").as_int(65535));
    Json handshake;
    std::string err;
    if (!capture_.start_live_stream(client_fd, iface, snaplen, handshake, err)) {
      return RpcResult::failure(-32003, err);
    }
    RpcResult r = RpcResult::success(std::move(handshake));
    r.detached_raw_fd = true;
    return r;
  }

  if (method == "dns_snoop.start") {
    return RpcResult::success(capture_.start_dns_snoop(
        params.get("interface").as_string(current_downstream_),
        static_cast<int>(params.get("timeout_sec").as_int(300))));
  }
  if (method == "dns_snoop.stop") return RpcResult::success(capture_.stop_dns_snoop());
  if (method == "dns_snoop.status") return RpcResult::success(capture_.dns_snoop_status());
  if (method == "dns_snoop.logs") {
    return RpcResult::success(capture_.dns_snoop_logs(static_cast<int>(params.get("limit").as_int(100))));
  }

  if (method == "tls_snoop.start") {
    return RpcResult::success(capture_.start_tls_snoop(
        params.get("interface").as_string(current_downstream_),
        static_cast<int>(params.get("timeout_sec").as_int(300))));
  }
  if (method == "tls_snoop.stop") return RpcResult::success(capture_.stop_tls_snoop());
  if (method == "tls_snoop.status") return RpcResult::success(capture_.tls_snoop_status());
  if (method == "tls_snoop.logs") {
    return RpcResult::success(capture_.tls_snoop_logs(static_cast<int>(params.get("limit").as_int(100))));
  }
  if (method == "tls_snoop.clear") {
    capture_.clear_tls_snoop_logs();
    return RpcResult::success(capture_.tls_snoop_status());
  }

  // LAN Services: Local .lan DNS, mDNS, NAT-PMP, L2 Bridge
  if (method == "local_dns.status") return RpcResult::success(lan_services_.local_dns_status(config_.data()));
  if (method == "local_dns.set") {
    Json patch = Json::object();
    patch["local_dns"] = params;
    std::string err;
    if (!config_.apply_patch(patch, &err)) return RpcResult::failure(-32003, err);
    reconcile();
    return RpcResult::success(lan_services_.local_dns_status(config_.data()));
  }
  if (method == "local_dns.host_set" || method == "local_dns.host_delete") {
    std::string host = params.get("host").as_string("");
    if (host.empty()) return RpcResult::failure(-32602, "missing host");
    Json hosts = config_.data().get("local_dns").get("hosts");
    if (method == "local_dns.host_delete") hosts.as_object_mut().erase(host);
    else hosts[host] = params.get("ip").as_string("");
    Json patch = Json::object();
    Json ld = Json::object();
    ld["hosts"] = std::move(hosts);
    patch["local_dns"] = std::move(ld);
    std::string err;
    if (!config_.apply_patch(patch, &err)) return RpcResult::failure(-32003, err);
    reconcile();
    return RpcResult::success(lan_services_.local_dns_status(config_.data()));
  }

  if (method == "mdns.status") return RpcResult::success(lan_services_.mdns_status(config_.data()));
  if (method == "mdns.set") {
    Json patch = Json::object();
    Json net = Json::object();
    net["mdns_reflector_enabled"] = params.get("enabled").as_bool(false);
    patch["network"] = std::move(net);
    std::string err;
    if (!config_.apply_patch(patch, &err)) return RpcResult::failure(-32003, err);
    reconcile();
    return RpcResult::success(lan_services_.mdns_status(config_.data()));
  }

  if (method == "natpmp.status") return RpcResult::success(lan_services_.natpmp_status(config_.data()));
  if (method == "natpmp.set") {
    Json patch = Json::object();
    patch["natpmp"] = params;
    std::string err;
    if (!config_.apply_patch(patch, &err)) return RpcResult::failure(-32003, err);
    reconcile();
    return RpcResult::success(lan_services_.natpmp_status(config_.data()));
  }
  if (method == "natpmp.clear") {
    lan_services_.clear_natpmp_leases();
    return RpcResult::success(lan_services_.natpmp_status(config_.data()));
  }

  if (method == "bridge.info") {
    return RpcResult::success(lan_services_.bridge_info(params.get("bridge").as_string(current_downstream_)));
  }
  if (method == "bridge.attach_usb") {
    return RpcResult::success(lan_services_.bridge_attach_usb(
        params.get("bridge").as_string(current_downstream_),
        params.get("interface").as_string(""),
        params.get("attached").as_bool(true)));
  }

  // RF Telemetry, Hotspot & Wi-Fi Direct Repeater, MAC Override
  if (method == "wifi.radio") {
    return RpcResult::success(LinuxRadioAndNetConfig::wifi_radio(params.get("interface").as_string("wlan0")));
  }
  if (method == "wifi.scan") {
    return RpcResult::success(LinuxRadioAndNetConfig::wifi_scan(params.get("interface").as_string("wlan0")));
  }
  if (method == "cellular.radio") return RpcResult::success(LinuxRadioAndNetConfig::cellular_radio());
  if (method == "hotspot.set") {
    return RpcResult::success(LinuxRadioAndNetConfig::hotspot_set(params.get("enabled").as_bool(true)));
  }
  if (method == "hotspot.wireless") {
    return RpcResult::success(LinuxRadioAndNetConfig::hotspot_wireless(config_.data(), current_downstream_));
  }
  if (method == "hotspot.p2p_repeater") {
    return RpcResult::success(LinuxRadioAndNetConfig::hotspot_p2p_repeater(params.get("enabled").as_bool(true)));
  }
  if (method == "interface.set_mac") {
    return RpcResult::success(radio_netcfg_.set_mac(
        params.get("interface").as_string(""), params.get("mac").as_string("random")));
  }
  if (method == "interface.restore_mac") {
    return RpcResult::success(radio_netcfg_.restore_mac(params.get("interface").as_string("")));
  }

  // Kernel Tuning, Conntrack & Diagnostics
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
    auto states = firewall_.read_conntrack(
        params.get("ip").as_string(""), params.get("proto").as_string(""),
        static_cast<int>(params.get("limit").as_int(200)));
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
    return RpcResult::success(LinuxDiagnostics::tcp_probe(
        params.get("host").as_string("223.5.5.5"),
        static_cast<int>(params.get("port").as_int(443)),
        params.get("interface").as_string(""),
        static_cast<int>(params.get("timeout_ms").as_int(2000))));
  }
  if (method == "network.ping") {
    return RpcResult::success(LinuxDiagnostics::ping(
        params.get("host").as_string("223.5.5.5"),
        params.get("interface").as_string(""),
        static_cast<int>(params.get("count").as_int(4)),
        static_cast<int>(params.get("timeout_ms").as_int(1500))));
  }
  if (method == "network.egress") {
    return RpcResult::success(LinuxDiagnostics::egress_stun(params.get("interface").as_string("")));
  }
  if (method == "network.routes") return RpcResult::success(LinuxDiagnostics::routes_table());
  if (method == "lan.ports") {
    return RpcResult::success(LinuxDiagnostics::lan_ports(
        params.get("host").as_string("127.0.0.1"),
        params.get("ports").as_string(""),
        static_cast<int>(params.get("timeout_ms").as_int(600)),
        params.get("interface").as_string("")));
  }
  if (method == "network.wol") {
    return RpcResult::success(LinuxDiagnostics::send_wol(
        params.get("mac").as_string(""),
        params.get("broadcast").as_string("255.255.255.255"),
        static_cast<int>(params.get("port").as_int(9))));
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
