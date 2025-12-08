#pragma once

#include "common/json.hpp"
#include "daemon/event_loop.hpp"

#include <functional>
#include <map>
#include <set>
#include <string>

namespace airgate {

struct RpcResult {
  bool ok = true;
  Json result;
  int error_code = 0;
  std::string error_message;
  bool keep_open_as_subscriber = false;
  bool detached_raw_fd = false;  // Used by capture.stream to take over client fd

  static RpcResult success(Json val) {
    RpcResult r;
    r.ok = true;
    r.result = std::move(val);
    return r;
  }
  static RpcResult failure(int code, std::string msg) {
    RpcResult r;
    r.ok = false;
    r.error_code = code;
    r.error_message = std::move(msg);
    return r;
  }
};

class RpcServer {
 public:
  using Handler = std::function<RpcResult(const std::string& method,
                                          const Json& params,
                                          int client_fd)>;

  RpcServer(EventLoop& loop, std::string socket_path);
  ~RpcServer();

  bool start(Handler handler, std::string* err = nullptr);
  void stop();

  // Push an NDJSON JSON-RPC 2.0 notification to all events.subscribe clients.
  void broadcast_event(const std::string& type, const Json& data);

  size_t active_clients() const { return buffers_.size(); }
  size_t subscriber_count() const { return subscribers_.size(); }

 private:
  void on_accept(int fd, uint32_t events);
  void on_client_data(int fd, uint32_t events);
  void handle_line(int fd, const std::string& line);
  void close_client(int fd);
  bool write_all(int fd, const std::string& data);

  EventLoop& loop_;
  std::string socket_path_;
  int listen_fd_ = -1;
  Handler handler_;
  std::map<int, std::string> buffers_;
  std::set<int> subscribers_;
};

}  // namespace airgate
