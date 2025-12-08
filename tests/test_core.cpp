#include "common/config.hpp"
#include "common/ipv4_classifier.hpp"
#include "common/json.hpp"
#include "daemon/event_loop.hpp"
#include "daemon/gateway_controller.hpp"
#include "daemon/rpc_server.hpp"
#include "daemon/topology_builder.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

using namespace airgate;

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
  assert(Json::parse(dumped, parsed, &err));
  assert(parsed.get("enabled").as_bool() == true);
  assert(parsed.get("count").as_int() == 42);
  assert(parsed.get("name").as_string() == "airgate\n\"test\"");
  assert(parsed.get("items").as_array().size() == 2);
  std::printf("[PASS] test_json\n");
}

static void test_ipv4_classifier() {
  assert(classify_ipv4("198.18.0.1").kind == "Fake-IP");
  assert(classify_ipv4("100.64.1.5").kind == "CGNAT");
  assert(classify_ipv4("169.254.10.2").kind == "Link-Local");
  assert(classify_ipv4("192.168.43.1").kind == "Private");
  assert(classify_ipv4("8.8.8.8").is_public == true);
  assert(classify_ipv4("not-an-ip").kind == "Invalid");
  std::printf("[PASS] test_ipv4_classifier\n");
}

static void test_config_atomic() {
  std::string path = "/tmp/airgate_test_config.json";
  ::unlink(path.c_str());

  ConfigStore store(path);
  assert(store.data().get("enabled").as_bool() == false);

  Json patch = Json::object();
  patch["enabled"] = true;
  Json gw = Json::object();
  gw["tcp_cc"] = "bbr";
  gw["ttl_fix"] = 65;
  patch["gateway"] = gw;

  std::string err;
  assert(store.apply_patch(patch, &err));

  ConfigStore reloaded(path);
  assert(reloaded.load());
  assert(reloaded.data().get("enabled").as_bool() == true);
  assert(reloaded.data().get("gateway").get("tcp_cc").as_string() == "bbr");
  assert(reloaded.data().get("gateway").get("ttl_fix").as_int() == 65);
  // Untouched nested defaults preserved
  assert(reloaded.data().get("gateway").get("tcp_mss_clamp").as_bool() == true);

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
  assert(topo.get("scenario").as_string() == "vpn_share");
  assert(topo.get("uplink").get("ipv4_class").as_string() == "Fake-IP");
  assert(topo.get("nodes").as_array().size() == 3);
  assert(topo.get("edges").as_array().size() == 2);
  std::printf("[PASS] test_topology_builder\n");
}

static std::string send_rpc_raw(const std::string& sock_path, const std::string& req_line) {
  int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  assert(fd >= 0);
  struct sockaddr_un addr {};
  addr.sun_family = AF_UNIX;
  std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);
  assert(::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);
  std::string line = req_line + "\n";
  assert(::write(fd, line.data(), line.size()) == static_cast<ssize_t>(line.size()));
  char buf[4096];
  ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
  ::close(fd);
  assert(n > 0);
  buf[n] = '\0';
  return std::string(buf);
}

static void test_rpc_roundtrip() {
  std::string sock = "/tmp/airgate_test.sock";
  std::string cfg_path = "/tmp/airgate_test_rpc_cfg.json";
  ::unlink(sock.c_str());
  ::unlink(cfg_path.c_str());

  EventLoop loop;
  ConfigStore cfg(cfg_path);
  RpcServer rpc(loop, sock);
  GatewayController ctrl(loop, cfg, rpc);

  std::string err;
  assert(rpc.start(
      [&](const std::string& m, const Json& p, int fd) { return ctrl.handle_rpc(m, p, fd); },
      &err));
  ctrl.start();

  std::thread server_thread([&]() { loop.run(); });

  std::string pong_raw = send_rpc_raw(
      sock, R"({"jsonrpc":"2.0","id":1,"method":"system.ping","params":{}})");
  Json pong;
  assert(Json::parse(pong_raw, pong));
  assert(pong.get("result").get("pong").as_bool() == true);
  assert(pong.get("result").get("platform").as_string() == "android");
  assert(pong.get("result").get("rss_kb").as_int() > 0);

  std::string status_raw = send_rpc_raw(
      sock, R"({"jsonrpc":"2.0","id":2,"method":"gateway.status","params":{}})");
  Json st;
  assert(Json::parse(status_raw, st));
  assert(st.get("result").get("enabled").as_bool() == false);

  loop.stop();
  // Wake poll_once with a quick ping so thread exits cleanly
  int wake_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (wake_fd >= 0) {
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, sock.c_str(), sizeof(addr.sun_path) - 1);
    ::connect(wake_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    ::close(wake_fd);
  }
  server_thread.join();

  rpc.stop();
  ::unlink(cfg_path.c_str());
  std::printf("[PASS] test_rpc_roundtrip (daemon RSS = %lld KB)\n",
              static_cast<long long>(pong.get("result").get("rss_kb").as_int()));
}

int main() {
  test_json();
  test_ipv4_classifier();
  test_config_atomic();
  test_topology_builder();
  test_rpc_roundtrip();
  std::printf("All AirGate Android core tests passed.\n");
  return 0;
}
