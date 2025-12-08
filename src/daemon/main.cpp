#include "common/config.hpp"
#include "common/log.hpp"
#include "daemon/event_loop.hpp"
#include "daemon/gateway_controller.hpp"
#include "daemon/rpc_server.hpp"

#include <csignal>
#include <cstdio>
#include <cstring>
#include <string>

namespace {
airgate::EventLoop* g_loop = nullptr;

void on_signal(int) {
  if (g_loop) g_loop->stop();
}
}  // namespace

int main(int argc, char** argv) {
  std::string socket_path = "/data/adb/airgate/run/airgate.sock";
  std::string config_path = "/data/adb/airgate/config.json";
  std::string log_path = "/data/adb/airgate/airgated.log";

  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
      socket_path = argv[++i];
    } else if (std::strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
      config_path = argv[++i];
    } else if (std::strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
      log_path = argv[++i];
    }
  }

  airgate::Logger::init(log_path, false);

  airgate::ConfigStore config(config_path);
  config.load();

  airgate::EventLoop loop;
  g_loop = &loop;
  std::signal(SIGTERM, on_signal);
  std::signal(SIGINT, on_signal);
  std::signal(SIGPIPE, SIG_IGN);

  airgate::RpcServer rpc(loop, socket_path);
  airgate::GatewayController controller(loop, config, rpc);

  std::string err;
  if (!rpc.start(
          [&](const std::string& method, const airgate::Json& params, int fd) {
            return controller.handle_rpc(method, params, fd);
          },
          &err)) {
    std::fprintf(stderr, "airgated: failed to start RPC server on %s: %s\n",
                 socket_path.c_str(), err.c_str());
    return 1;
  }

  controller.start();
  loop.run();

  controller.shutdown();
  rpc.stop();
  return 0;
}
