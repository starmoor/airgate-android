#include "common/config.hpp"
#include "common/ipv4_classifier.hpp"
#include "common/json.hpp"
#include "daemon/event_loop.hpp"
#include "daemon/gateway_controller.hpp"
#include "daemon/rpc_server.hpp"
#include "daemon/topology_builder.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

using namespace airgate;

#define CHECK(cond)                                                          \
  do {                                                                       \
    if (!(cond)) {                                                           \
      std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, \
                   #cond);                                                   \
      std::exit(1);                                                          \
    }                                                                        \
  } while (0)

static void test_json() {
  Json obj = Json::object();
  obj["enabled"] = true;
  obj["count"] = 42;
  obj["name"] = "airgate\n\"test\"";
  Json arr = Json::array();
  arr.push_back(1);
  arr.push_back("two");
  obj["items"] = arr;

  std::string dumped = obj.dump();
  Json parsed;
  std::string err;
  CHECK(Json::parse(dumped, parsed, &err));
  CHECK(parsed.get("enabled").as_bool() == true);
  CHECK(parsed.get("count").as_int() == 42);
  CHECK(parsed.get("name").as_string() == "airgate\n\"test\"");
  CHECK(parsed.get("items").as_array().size() == 2);
  std::printf("[PASS] test_json\n");
}

static void test_ipv4_classifier() {
  CHECK(classify_ipv4("198.18.0.1").kind == "Fake-IP");
  CHECK(classify_ipv4("100.64.1.5").kind == "CGNAT");
  CHECK(classify_ipv4("169.254.10.2").kind == "Link-Local");
  CHECK(classify_ipv4("192.168.43.1").kind == "Private");
  CHECK(classify_ipv4("8.8.8.8").is_public == true);
  CHECK(classify_ipv4("not-an-ip").kind == "Invalid");
  std::printf("[PASS] test_ipv4_classifier\n");
}

static void test_config_atomic() {
  std::string path = "/tmp/airgate_test_config.json";
  ::unlink(path.c_str());

  ConfigStore store(path);
  CHECK(store.data().get("enabled").as_bool() == false);

  Json patch = Json::object();
  patch["enabled"] = true;
  Json gw = Json::object();
  gw["tcp_cc"] = "bbr";
  gw["ttl_fix"] = 65;
  patch["gateway"] = gw;

  std::string err;
  CHECK(store.apply_patch(patch, &err));

  ConfigStore reloaded(path);
  CHECK(reloaded.load());
  CHECK(reloaded.data().get("enabled").as_bool() == true);
  CHECK(reloaded.data().get("gateway").get("tcp_cc").as_string() == "bbr");
  CHECK(reloaded.data().get("gateway").get("ttl_fix").as_int() == 65);
  CHECK(reloaded.data().get("gateway").get("tcp_mss_clamp").as_bool() == true);

  ::unlink(path.c_str());
  std::printf("[PASS] test_config_atomic\n");
}

static void test_topology_builder() {
  Json cfg = ConfigStore::default_config();
  cfg["enabled"] = true;
  cfg["pbr"]["enabled"] = true;
  cfg["qos"]["enabled"] = true;
  cfg["gateway"]["ttl_fix"] = 65;

  std::vector<NetInterface> ifaces = {
      {"tun0", "vpn", true, true, "198.18.0.1", "", "", 1500, 0, 0},
      {"ap0", "ap", true, true, "192.168.43.1", "", "", 1500, 0, 0},
  };
  std::vector<ClientInfo> clients = {
      {"192.168.43.10", "aa:bb:cc:dd:ee:01", "ap0", "", "MacBook", true, false, "tun0", 1024, 512},
  };

  Json topo = TopologyBuilder::build(cfg, ifaces, "ap0", "tun0", clients);
  CHECK(topo.get("scenario").as_string() == "vpn_share");
  CHECK(topo.get("uplink").get("ipv4_class").as_string() == "Fake-IP");
  CHECK(topo.get("nodes").as_array().size() == 3);
  CHECK(topo.get("edges").as_array().size() == 2);
  std::printf("[PASS] test_topology_builder\n");
}

static void test_controller_rpc() {
  std::string cfg_path = "/tmp/airgate_test_ctrl_cfg.json";
  ::unlink(cfg_path.c_str());

  EventLoop loop;
  ConfigStore cfg(cfg_path);
  RpcServer rpc(loop, "/tmp/airgate_unused.sock");
  GatewayController ctrl(loop, cfg, rpc);
  ctrl.start();

  auto ping = ctrl.handle_rpc("system.ping", Json::object(), -1);
  CHECK(ping.ok);
  CHECK(ping.result.get("pong").as_bool() == true);
  CHECK(ping.result.get("platform").as_string() == "android");
  CHECK(ping.result.get("rss_kb").as_int() > 0);

  auto st = ctrl.handle_rpc("gateway.status", Json::object(), -1);
  CHECK(st.ok);
  CHECK(st.result.get("enabled").as_bool() == false);

  Json pbr_params = Json::object();
  Json pbr_rules = Json::array();
  Json r = Json::object();
  r["client_ip"] = "192.168.43.10";
  r["uplink"] = "tun0";
  pbr_rules.push_back(r);
  pbr_params["enabled"] = true;
  pbr_params["rules"] = pbr_rules;
  auto pbr_res = ctrl.handle_rpc("pbr.set", pbr_params, -1);
  CHECK(pbr_res.ok);
  CHECK(pbr_res.result.get("enabled").as_bool() == true);

  Json qos_params = Json::object();
  Json qos_rules = Json::array();
  Json qr = Json::object();
  qr["client_ip"] = "192.168.43.10";
  qr["down_kbps"] = 5000;
  qr["delay_ms"] = 80;
  qr["loss_pct"] = 2.5;
  qos_rules.push_back(qr);
  qos_params["enabled"] = true;
  qos_params["rules"] = qos_rules;
  auto qos_res = ctrl.handle_rpc("qos.set", qos_params, -1);
  CHECK(qos_res.ok);
  CHECK(qos_res.result.get("rules").as_array().size() == 1);

  auto reset_res = ctrl.handle_rpc("system.reset", Json::object(), -1);
  CHECK(reset_res.ok);
  CHECK(reset_res.result.get("pbr").get("enabled").as_bool() == false);
  CHECK(reset_res.result.get("qos").get("enabled").as_bool() == false);

  ::unlink(cfg_path.c_str());
  std::printf("[PASS] test_controller_rpc (host RSS = %lld KB)\n",
              static_cast<long long>(ping.result.get("rss_kb").as_int()));
}

int main() {
  test_json();
  test_ipv4_classifier();
  test_config_atomic();
  test_topology_builder();
  test_controller_rpc();
  std::printf("All AirGate Android core tests passed.\n");
  return 0;
}
