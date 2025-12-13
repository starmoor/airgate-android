#include "common/json.hpp"

#include <cstdio>
#include <cstdlib>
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

bool send_rpc_line(int fd, const std::string& method, const airgate::Json& params) {
  airgate::Json req = airgate::Json::object();
  req["jsonrpc"] = "2.0";
  req["id"] = 1;
  req["method"] = method;
  req["params"] = params;
  std::string line = req.dump() + "\n";
  return ::write(fd, line.data(), line.size()) == static_cast<ssize_t>(line.size());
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
  if (!send_rpc_line(fd, method, params)) {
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

  if (!airgate::Json::parse(resp, out, &err)) return false;
  if (out.has("error")) {
    err = out.get("error").get("message").as_string("RPC error");
    return false;
  }
  return true;
}

int run_stream_mode(const std::string& socket_path,
                    const std::string& method,
                    const airgate::Json& params,
                    bool raw_binary) {
  int fd = connect_unix(socket_path);
  if (fd < 0) {
    std::fprintf(stderr, "Error: cannot connect to airgated at %s\n", socket_path.c_str());
    return 1;
  }
  if (!send_rpc_line(fd, method, params)) {
    ::close(fd);
    return 1;
  }

  // Read first handshake line
  std::string line;
  char c = 0;
  while (::read(fd, &c, 1) == 1) {
    if (c == '\n') break;
    line.push_back(c);
  }
  airgate::Json hs;
  if (!airgate::Json::parse(line, hs) || hs.has("error")) {
    std::fprintf(stderr, "Error: %s\n", line.c_str());
    ::close(fd);
    return 1;
  }

  if (!raw_binary) {
    std::printf("%s\n", line.c_str());
    std::fflush(stdout);
  }

  char buf[8192];
  while (true) {
    ssize_t n = ::read(fd, buf, sizeof(buf));
    if (n <= 0) break;
    ssize_t w = ::write(STDOUT_FILENO, buf, static_cast<size_t>(n));
    if (w <= 0) break;
  }
  ::close(fd);
  return 0;
}

void print_usage() {
  std::printf(
      "Usage: airgatectl [--json] [--socket PATH] <command> [args...]\n"
      "Core:\n"
      "  ping | status | enable | disable | reset | watch\n"
      "  uplink <auto|wifi|vpn|usb|native> [iface]\n"
      "  link list | clients | block <ip> | unblock <ip> | topology\n"
      "Android PBR & QoS:\n"
      "  pbr set <client_ip> <uplink> | pbr clear\n"
      "  qos set <ip> <down_kbps> [delay_ms] [loss_pct] | qos clear\n"
      "Kernel & Radio:\n"
      "  tuning show | tuning cc <bbr|cubic> | tuning ttl <0|65>\n"
      "  wifi radio [if] | wifi scan [if] | cellular radio | hotspot <on|off|p2p-on|p2p-off>\n"
      "  mac set <iface> <mac|random> | mac restore <iface>\n"
      "LAN Services:\n"
      "  local-dns <status|on|off> | local-dns host <name> <ip>\n"
      "  mdns <status|on|off> | natpmp <status|on|off|clear> | bridge show [br]\n"
      "Capture & Diagnostics:\n"
      "  capture start [if] [sec] | capture stop | capture status | capture stream [if]\n"
      "  dns-snoop <start|stop|status|logs> [if] | tls-snoop <start|stop|status|logs> [if]\n"
      "  states [--ip IP] | routes | egress [if] | ping <host> [if] | ports <host> [spec]\n"
      "  wol <mac> [broadcast] | power\n");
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

  const std::string& cmd = args[0];
  airgate::Json params = airgate::Json::object();

  // Long-lived streaming modes
  if (cmd == "watch") {
    return run_stream_mode(socket_path, "events.subscribe", params, false);
  }
  if (cmd == "capture" && args.size() >= 2 && args[1] == "stream") {
    if (args.size() >= 3) params["interface"] = args[2];
    return run_stream_mode(socket_path, "capture.stream", params, true);
  }

  std::string method;
  if (cmd == "ping") method = "system.ping";
  else if (cmd == "status") method = "gateway.status";
  else if (cmd == "enable" || cmd == "disable") {
    method = "config.set";
    params["enabled"] = (cmd == "enable");
  } else if (cmd == "reset") method = "system.reset";
  else if (cmd == "uplink" && args.size() >= 2) {
    method = "config.set";
    airgate::Json u = airgate::Json::object();
    u["mode"] = args[1];
    if (args.size() >= 3) u["interface"] = args[2];
    params["uplink"] = std::move(u);
  } else if (cmd == "link") method = "network.interfaces";
  else if (cmd == "clients") method = "clients.list";
  else if ((cmd == "block" || cmd == "unblock") && args.size() >= 2) {
    method = (cmd == "block") ? "clients.block" : "clients.unblock";
    params["ip"] = args[1];
  } else if (cmd == "pbr" && args.size() >= 2) {
    if (args[1] == "clear") method = "pbr.clear";
    else if (args[1] == "set" && args.size() >= 4) {
      method = "pbr.set";
      airgate::Json rules = airgate::Json::array();
      airgate::Json r = airgate::Json::object();
      r["client_ip"] = args[2];
      r["uplink"] = args[3];
      rules.push_back(std::move(r));
      params["enabled"] = true;
      params["rules"] = std::move(rules);
    }
  } else if (cmd == "qos" && args.size() >= 2) {
    if (args[1] == "clear") method = "qos.clear";
    else if (args[1] == "set" && args.size() >= 4) {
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
    }
  } else if (cmd == "tuning" && args.size() >= 2) {
    if (args[1] == "show") method = "gateway.tuning";
    else if (args[1] == "cc" && args.size() >= 3) {
      method = "gateway.set_tuning";
      params["tcp_cc"] = args[2];
    } else if (args[1] == "ttl" && args.size() >= 3) {
      method = "gateway.set_tuning";
      params["ttl_fix"] = std::atoi(args[2].c_str());
    }
  } else if (cmd == "wifi" && args.size() >= 2) {
    method = (args[1] == "scan") ? "wifi.scan" : "wifi.radio";
    if (args.size() >= 3) params["interface"] = args[2];
  } else if (cmd == "cellular") {
    method = "cellular.radio";
  } else if (cmd == "hotspot" && args.size() >= 2) {
    if (args[1] == "on" || args[1] == "off") {
      method = "hotspot.set";
      params["enabled"] = (args[1] == "on");
    } else if (args[1] == "p2p-on" || args[1] == "p2p-off") {
      method = "hotspot.p2p_repeater";
      params["enabled"] = (args[1] == "p2p-on");
    }
  } else if (cmd == "mac" && args.size() >= 3) {
    if (args[1] == "set" && args.size() >= 4) {
      method = "interface.set_mac";
      params["interface"] = args[2];
      params["mac"] = args[3];
    } else if (args[1] == "restore") {
      method = "interface.restore_mac";
      params["interface"] = args[2];
    }
  } else if (cmd == "local-dns" && args.size() >= 2) {
    if (args[1] == "status") method = "local_dns.status";
    else if (args[1] == "on" || args[1] == "off") {
      method = "local_dns.set";
      params["enabled"] = (args[1] == "on");
    } else if (args[1] == "host" && args.size() >= 4) {
      method = "local_dns.host_set";
      params["host"] = args[2];
      params["ip"] = args[3];
    }
  } else if (cmd == "mdns" && args.size() >= 2) {
    if (args[1] == "status") method = "mdns.status";
    else if (args[1] == "on" || args[1] == "off") {
      method = "mdns.set";
      params["enabled"] = (args[1] == "on");
    }
  } else if (cmd == "natpmp" && args.size() >= 2) {
    if (args[1] == "status") method = "natpmp.status";
    else if (args[1] == "clear") method = "natpmp.clear";
    else if (args[1] == "on" || args[1] == "off") {
      method = "natpmp.set";
      params["enabled"] = (args[1] == "on");
    }
  } else if (cmd == "bridge") {
    method = "bridge.info";
    if (args.size() >= 3) params["bridge"] = args[2];
  } else if (cmd == "capture" && args.size() >= 2) {
    if (args[1] == "start") {
      method = "capture.start";
      if (args.size() >= 3) params["interface"] = args[2];
      if (args.size() >= 4) params["timeout_sec"] = std::atoi(args[3].c_str());
    } else if (args[1] == "stop") method = "capture.stop";
    else if (args[1] == "status") method = "capture.status";
    else if (args[1] == "files") method = "capture.files";
  } else if ((cmd == "dns-snoop" || cmd == "tls-snoop") && args.size() >= 2) {
    std::string prefix = (cmd == "dns-snoop") ? "dns_snoop." : "tls_snoop.";
    method = prefix + args[1];
    if (args.size() >= 3) params["interface"] = args[2];
  } else if (cmd == "states") {
    method = "conntrack.states";
    for (size_t i = 1; i + 1 < args.size(); ++i) {
      if (args[i] == "--ip") params["ip"] = args[i + 1];
    }
  } else if (cmd == "routes") method = "network.routes";
  else if (cmd == "egress") {
    method = "network.egress";
    if (args.size() >= 2) params["interface"] = args[1];
  } else if (cmd == "ping" && args.size() >= 2) {
    method = "network.ping";
    params["host"] = args[1];
    if (args.size() >= 3) params["interface"] = args[2];
  } else if (cmd == "ports" && args.size() >= 2) {
    method = "lan.ports";
    params["host"] = args[1];
    if (args.size() >= 3) params["ports"] = args[2];
  } else if (cmd == "wol" && args.size() >= 2) {
    method = "network.wol";
    params["mac"] = args[1];
    if (args.size() >= 3) params["broadcast"] = args[2];
  } else if (cmd == "topology") method = "network.topology";
  else if (cmd == "power") method = "power.status";

  if (method.empty()) {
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
  if (!json_mode && cmd == "status") {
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
