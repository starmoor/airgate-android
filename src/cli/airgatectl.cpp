#include "common/json.hpp"

#include <cstdio>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

namespace {

int connect_unix(const std::string& path) {
  int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  struct sockaddr_un addr {};
  addr.sun_family = AF_UNIX;
  if (path.size() >= sizeof(addr.sun_path)) {
    ::close(fd);
    return -1;
  }
  std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
  if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

bool rpc_call(const std::string& socket_path,
              const std::string& method,
              const airgate::Json& params,
              airgate::Json& out,
              std::string& err) {
  int fd = connect_unix(socket_path);
  if (fd < 0) {
    err = "cannot connect to airgated at " + socket_path;
    return false;
  }

  airgate::Json req = airgate::Json::object();
  req["jsonrpc"] = "2.0";
  req["id"] = 1;
  req["method"] = method;
  req["params"] = params;
  std::string line = req.dump() + "\n";

  ssize_t w = ::write(fd, line.data(), line.size());
  if (w != static_cast<ssize_t>(line.size())) {
    ::close(fd);
    err = "write failed";
    return false;
  }

  std::string resp;
  char buf[4096];
  while (true) {
    ssize_t n = ::read(fd, buf, sizeof(buf));
    if (n <= 0) break;
    resp.append(buf, static_cast<size_t>(n));
    size_t nl = resp.find('\n');
    if (nl != std::string::npos) {
      resp.resize(nl);
      break;
    }
  }
  ::close(fd);

  if (!airgate::Json::parse(resp, out, &err)) {
    return false;
  }
  if (out.has("error")) {
    err = out.get("error").get("message").as_string("RPC error");
    return false;
  }
  return true;
}

void print_usage() {
  std::printf(
      "Usage: airgatectl [--json] [--socket PATH] <command> [args...]\n"
      "Commands:\n"
      "  ping                          Check daemon liveness & RSS memory\n"
      "  status                        Show gateway status\n"
      "  enable | disable              Toggle AirGate master switch\n"
      "  uplink <auto|wifi|vpn|usb|native> [iface]\n"
      "  link list                     List network interfaces\n"
      "  clients                       List connected downstream clients\n"
      "  block <ip> | unblock <ip>     Block or unblock a client IP\n"
      "  pbr set <client_ip> <uplink>  Route a specific client via uplink\n"
      "  pbr clear                     Clear per-client PBR rules\n"
      "  qos set <ip> <down_kbps> [delay_ms] [loss_pct]\n"
      "  qos clear                     Clear per-client QoS/netem rules\n"
      "  tuning show                   Show Linux kernel network tuning\n"
      "  tuning cc <bbr|cubic>         Set TCP congestion control\n"
      "  tuning ttl <0|65>             Set carrier hotspot TTL spoof\n"
      "  states [--ip IP]              Inspect kernel conntrack table\n"
      "  topology                      Show smart 3-tier topology JSON\n"
      "  power                         Show battery & power guard state\n"
      "  reset                         Reset all AirGate settings & rollback\n");
}

}  // namespace

int main(int argc, char** argv) {
  bool json_mode = false;
  std::string socket_path = "/data/adb/airgate/run/airgate.sock";
  std::vector<std::string> args;

  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], "--json") == 0) {
      json_mode = true;
    } else if (std::strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
      socket_path = argv[++i];
    } else {
      args.emplace_back(argv[i]);
    }
  }

  if (args.empty() || args[0] == "-h" || args[0] == "--help") {
    print_usage();
    return 0;
  }

  std::string method;
  airgate::Json params = airgate::Json::object();
  const std::string& cmd = args[0];

  if (cmd == "ping") {
    method = "system.ping";
  } else if (cmd == "status") {
    method = "gateway.status";
  } else if (cmd == "enable" || cmd == "disable") {
    method = "config.set";
    params["enabled"] = (cmd == "enable");
  } else if (cmd == "uplink" && args.size() >= 2) {
    method = "config.set";
    airgate::Json u = airgate::Json::object();
    u["mode"] = args[1];
    if (args.size() >= 3) u["interface"] = args[2];
    params["uplink"] = std::move(u);
  } else if (cmd == "link") {
    method = "network.interfaces";
  } else if (cmd == "clients") {
    method = "clients.list";
  } else if ((cmd == "block" || cmd == "unblock") && args.size() >= 2) {
    method = (cmd == "block") ? "clients.block" : "clients.unblock";
    params["ip"] = args[1];
  } else if (cmd == "pbr" && args.size() >= 2) {
    if (args[1] == "clear") {
      method = "pbr.clear";
    } else if (args[1] == "set" && args.size() >= 4) {
      method = "pbr.set";
      airgate::Json rules = airgate::Json::array();
      airgate::Json r = airgate::Json::object();
      r["client_ip"] = args[2];
      r["uplink"] = args[3];
      rules.push_back(std::move(r));
      params["enabled"] = true;
      params["rules"] = std::move(rules);
    } else {
      print_usage();
      return 2;
    }
  } else if (cmd == "qos" && args.size() >= 2) {
    if (args[1] == "clear") {
      method = "qos.clear";
    } else if (args[1] == "set" && args.size() >= 4) {
      method = "qos.set";
      airgate::Json rules = airgate::Json::array();
      airgate::Json r = airgate::Json::object();
      r["client_ip"] = args[2];
      r["down_kbps"] = std::atoi(args[3].c_str());
      if (args.size() >= 5) r["delay_ms"] = std::atoi(args[4].c_str());
      if (args.size() >= 6) r["loss_pct"] = std::atof(args[5].c_str());
      rules.push_back(std::move(r));
      params["enabled"] = true;
      params["rules"] = std::move(rules);
    } else {
      print_usage();
      return 2;
    }
  } else if (cmd == "tuning" && args.size() >= 2) {
    if (args[1] == "show") {
      method = "gateway.tuning";
    } else if (args[1] == "cc" && args.size() >= 3) {
      method = "gateway.set_tuning";
      params["tcp_cc"] = args[2];
    } else if (args[1] == "ttl" && args.size() >= 3) {
      method = "gateway.set_tuning";
      params["ttl_fix"] = std::atoi(args[2].c_str());
    } else {
      print_usage();
      return 2;
    }
  } else if (cmd == "states") {
    method = "conntrack.states";
    for (size_t i = 1; i + 1 < args.size(); ++i) {
      if (args[i] == "--ip") params["ip"] = args[i + 1];
    }
  } else if (cmd == "topology") {
    method = "network.topology";
  } else if (cmd == "power") {
    method = "power.status";
  } else if (cmd == "reset") {
    method = "system.reset";
  } else {
    print_usage();
    return 2;
  }

  airgate::Json resp;
  std::string err;
  if (!rpc_call(socket_path, method, params, resp, err)) {
    std::fprintf(stderr, "Error: %s\n", err.c_str());
    return 1;
  }

  const airgate::Json& result = resp.get("result");
  if (json_mode || cmd == "topology" || cmd == "tuning" || cmd == "states" ||
      cmd == "link" || cmd == "clients" || cmd == "power" || cmd == "pbr" ||
      cmd == "qos" || cmd == "reset") {
    std::printf("%s\n", result.dump(2).c_str());
    return 0;
  }

  if (cmd == "status") {
    std::printf("AirGate Android (%s)\n",
                result.get("enabled").as_bool() ? "ENABLED" : "DISABLED");
    std::printf("  Hotspot   : %s (%s %s)\n",
                result.get("hotspot_active").as_bool() ? "ACTIVE" : "IDLE",
                result.get("bridge_interface").as_string("-").c_str(),
                result.get("bridge_ipv4").as_string("").c_str());
    std::printf("  Uplink    : mode=%s effective=%s\n",
                result.get("uplink_mode").as_string("auto").c_str(),
                result.get("effective_uplink").as_string("native").c_str());
    std::printf("  Clients   : %lld (PBR=%lld, QoS=%lld)\n",
                static_cast<long long>(result.get("clients_count").as_int()),
                static_cast<long long>(result.get("pbr_active_rules").as_int()),
                static_cast<long long>(result.get("qos_active_rules").as_int()));
    std::printf("  Daemon RSS: %lld KB\n",
                static_cast<long long>(result.get("rss_kb").as_int()));
    return 0;
  }

  std::printf("%s\n", result.dump(2).c_str());
  return 0;
}
