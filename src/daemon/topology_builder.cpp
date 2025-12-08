#include "daemon/topology_builder.hpp"
#include "common/ipv4_classifier.hpp"

namespace airgate {

Json TopologyBuilder::build(const Json& config,
                            const std::vector<NetInterface>& ifaces,
                            const std::string& downstream_if,
                            const std::string& uplink_if,
                            const std::vector<ClientInfo>& clients) {
  bool enabled = config.get("enabled").as_bool(false);

  const NetInterface* up_info = nullptr;
  const NetInterface* down_info = nullptr;
  for (const auto& i : ifaces) {
    if (!uplink_if.empty() && i.name == uplink_if) up_info = &i;
    if (!downstream_if.empty() && i.name == downstream_if) down_info = &i;
  }

  std::string scenario = "disabled";
  if (enabled) {
    if (downstream_if.empty()) {
      scenario = "standby";
    } else if (!up_info) {
      scenario = "cellular_nat";
    } else if (up_info->kind == "vpn") {
      scenario = "vpn_share";
    } else if (up_info->kind == "wifi") {
      scenario = "wifi_repeat";
    } else if (up_info->kind == "usb") {
      scenario = config.get("usb_wan").get("mode").as_string("nat") == "bridge"
                     ? "usb_bridge"
                     : "usb_nat";
    } else {
      scenario = "cellular_nat";
    }
  }

  Json uplink = Json::object();
  uplink["interface"] = uplink_if;
  uplink["kind"] = up_info ? up_info->kind : "native";
  uplink["ipv4"] = up_info ? up_info->ipv4 : "";
  if (up_info && !up_info->ipv4.empty()) {
    auto cls = classify_ipv4(up_info->ipv4);
    uplink["ipv4_class"] = cls.kind;
    uplink["badge"] = cls.badge;
  }

  Json gateway = Json::object();
  gateway["downstream_interface"] = downstream_if;
  gateway["downstream_ipv4"] = down_info ? down_info->ipv4 : "";
  Json services = Json::array();
  if (config.get("pbr").get("enabled").as_bool(false)) services.push_back("pbr");
  if (config.get("qos").get("enabled").as_bool(false)) services.push_back("qos");
  if (config.get("dns_override").get("enabled").as_bool(false)) services.push_back("dns_override");
  if (config.get("redirect").get("enabled").as_bool(false)) services.push_back("mitm_redirect");
  if (config.get("gateway").get("ttl_fix").as_int(0) > 0) services.push_back("ttl_fix");
  if (config.get("hotspot").get("ap_isolation").as_bool(false)) services.push_back("ap_isolation");
  gateway["active_services"] = std::move(services);

  Json nodes = Json::array();
  Json edges = Json::array();

  Json up_node = Json::object();
  up_node["id"] = "uplink";
  up_node["label"] = uplink_if.empty() ? "OS Default" : uplink_if;
  up_node["tier"] = 0;
  nodes.push_back(std::move(up_node));

  Json gw_node = Json::object();
  gw_node["id"] = "gateway";
  gw_node["label"] = downstream_if.empty() ? "AirGate (Standby)" : ("AirGate (" + downstream_if + ")");
  gw_node["tier"] = 1;
  nodes.push_back(std::move(gw_node));

  Json up_edge = Json::object();
  up_edge["from"] = "gateway";
  up_edge["to"] = "uplink";
  up_edge["label"] = scenario;
  edges.push_back(std::move(up_edge));

  Json client_list = Json::array();
  for (const auto& c : clients) {
    Json cj = Json::object();
    cj["ip"] = c.ip;
    cj["mac"] = c.mac;
    cj["alias"] = c.alias;
    cj["blocked"] = c.blocked;
    cj["pbr_uplink"] = c.pbr_uplink;
    client_list.push_back(std::move(cj));

    Json cn = Json::object();
    cn["id"] = "client:" + c.ip;
    cn["label"] = c.alias.empty() ? c.ip : c.alias;
    cn["tier"] = 2;
    nodes.push_back(std::move(cn));

    Json ce = Json::object();
    ce["from"] = "client:" + c.ip;
    ce["to"] = "gateway";
    ce["label"] = c.blocked ? "blocked" : (c.pbr_uplink.empty() ? "default" : ("pbr:" + c.pbr_uplink));
    edges.push_back(std::move(ce));
  }

  Json anomalies = Json::array();
  if (enabled && !downstream_if.empty() && uplink_if.empty() &&
      config.get("uplink").get("mode").as_string("auto") != "native") {
    anomalies.push_back("Requested uplink mode has no active interface; falling back to OS default");
  }

  Json out = Json::object();
  out["scenario"] = scenario;
  out["enabled"] = enabled;
  out["uplink"] = std::move(uplink);
  out["gateway"] = std::move(gateway);
  out["clients"] = std::move(client_list);
  out["nodes"] = std::move(nodes);
  out["edges"] = std::move(edges);
  out["anomalies"] = std::move(anomalies);
  return out;
}

}  // namespace airgate
