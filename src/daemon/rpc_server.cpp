#include "daemon/rpc_server.hpp"
#include "common/log.hpp"

#include <cerrno>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace airgate {

namespace {
constexpr size_t kMaxLineBytes = 256 * 1024;
constexpr size_t kMaxClients = 32;

void set_nonblocking(int fd) {
  int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  int fdflags = ::fcntl(fd, F_GETFD, 0);
  if (fdflags >= 0) ::fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC);
}
}  // namespace

RpcServer::RpcServer(EventLoop& loop, std::string socket_path)
    : loop_(loop), socket_path_(std::move(socket_path)) {}

RpcServer::~RpcServer() {
  stop();
}

bool RpcServer::start(Handler handler, std::string* err) {
  handler_ = std::move(handler);
  ::unlink(socket_path_.c_str());

  listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (listen_fd_ < 0) {
    if (err) *err = "socket(AF_UNIX) failed";
    return false;
  }
  set_nonblocking(listen_fd_);

  struct sockaddr_un addr {};
  addr.sun_family = AF_UNIX;
  if (socket_path_.size() >= sizeof(addr.sun_path)) {
    ::close(listen_fd_);
    listen_fd_ = -1;
    if (err) *err = "unix socket path too long";
    return false;
  }
  std::strncpy(addr.sun_path, socket_path_.c_str(), sizeof(addr.sun_path) - 1);

  if (::bind(listen_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
    if (err) *err = std::string("bind failed: ") + std::strerror(errno);
    ::close(listen_fd_);
    listen_fd_ = -1;
    return false;
  }
  ::chmod(socket_path_.c_str(), 0660);

  if (::listen(listen_fd_, 16) != 0) {
    if (err) *err = std::string("listen failed: ") + std::strerror(errno);
    ::close(listen_fd_);
    listen_fd_ = -1;
    return false;
  }

  return loop_.add_fd(listen_fd_, EventLoop::kReadable,
                      [this](int fd, uint32_t ev) { on_accept(fd, ev); });
}

void RpcServer::stop() {
  std::vector<int> fds;
  for (const auto& kv : buffers_) fds.push_back(kv.first);
  for (int fd : fds) close_client(fd);

  if (listen_fd_ >= 0) {
    loop_.remove_fd(listen_fd_);
    ::close(listen_fd_);
    listen_fd_ = -1;
  }
  if (!socket_path_.empty()) {
    ::unlink(socket_path_.c_str());
  }
}

void RpcServer::on_accept(int, uint32_t) {
  while (true) {
    int cfd = ::accept(listen_fd_, nullptr, nullptr);
    if (cfd < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      break;
    }
    if (buffers_.size() >= kMaxClients) {
      ::close(cfd);
      continue;
    }
    set_nonblocking(cfd);
    buffers_[cfd] = "";
    loop_.add_fd(cfd, EventLoop::kReadable,
                 [this](int fd, uint32_t ev) { on_client_data(fd, ev); });
  }
}

void RpcServer::on_client_data(int fd, uint32_t) {
  char chunk[4096];
  while (true) {
    ssize_t n = ::read(fd, chunk, sizeof(chunk));
    if (n > 0) {
      auto it = buffers_.find(fd);
      if (it == buffers_.end()) return;
      it->second.append(chunk, static_cast<size_t>(n));
      if (it->second.size() > kMaxLineBytes) {
        close_client(fd);
        return;
      }
      size_t nl = 0;
      while ((nl = it->second.find('\n')) != std::string::npos) {
        std::string line = it->second.substr(0, nl);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        it->second.erase(0, nl + 1);
        if (!line.empty()) {
          handle_line(fd, line);
          // Client might have been closed or detached by handler
          if (buffers_.find(fd) == buffers_.end()) return;
          it = buffers_.find(fd);
        }
      }
    } else if (n == 0) {
      close_client(fd);
      return;
    } else {
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      close_client(fd);
      return;
    }
  }
}

void RpcServer::handle_line(int fd, const std::string& line) {
  Json req;
  std::string parse_err;
  if (!Json::parse(line, req, &parse_err) || !req.is_object()) {
    Json resp = Json::object();
    resp["jsonrpc"] = "2.0";
    resp["id"] = nullptr;
    Json err = Json::object();
    err["code"] = -32600;
    err["message"] = "Invalid JSON-RPC request: " + parse_err;
    resp["error"] = std::move(err);
    write_all(fd, resp.dump() + "\n");
    return;
  }

  Json id = req.has("id") ? req.get("id") : Json(nullptr);
  std::string method = req.get("method").as_string();
  Json params = req.has("params") ? req.get("params") : Json::object();

  if (method.empty()) {
    Json resp = Json::object();
    resp["jsonrpc"] = "2.0";
    resp["id"] = id;
    Json err = Json::object();
    err["code"] = -32600;
    err["message"] = "Missing method";
    resp["error"] = std::move(err);
    write_all(fd, resp.dump() + "\n");
    return;
  }

  if (method == "events.subscribe") {
    subscribers_.insert(fd);
    Json resp = Json::object();
    resp["jsonrpc"] = "2.0";
    resp["id"] = id;
    Json res = Json::object();
    res["subscribed"] = true;
    resp["result"] = std::move(res);
    write_all(fd, resp.dump() + "\n");
    return;
  }

  RpcResult res = handler_
                      ? handler_(method, params, fd)
                      : RpcResult::failure(-32601, "No handler registered");

  Json resp = Json::object();
  resp["jsonrpc"] = "2.0";
  resp["id"] = id;
  if (res.ok) {
    resp["result"] = std::move(res.result);
  } else {
    Json err = Json::object();
    err["code"] = res.error_code;
    err["message"] = res.error_message;
    resp["error"] = std::move(err);
  }
  write_all(fd, resp.dump() + "\n");

  if (res.detached_raw_fd) {
    loop_.remove_fd(fd);
    subscribers_.erase(fd);
    buffers_.erase(fd);
  }
}

void RpcServer::broadcast_event(const std::string& type, const Json& data) {
  if (subscribers_.empty()) return;
  Json note = Json::object();
  note["jsonrpc"] = "2.0";
  note["method"] = "event";
  Json params = Json::object();
  params["type"] = type;
  params["ts"] = static_cast<int64_t>(std::time(nullptr));
  params["data"] = data;
  note["params"] = std::move(params);
  std::string payload = note.dump() + "\n";

  std::vector<int> dead;
  for (int fd : subscribers_) {
    if (!write_all(fd, payload)) dead.push_back(fd);
  }
  for (int fd : dead) close_client(fd);
}

void RpcServer::close_client(int fd) {
  loop_.remove_fd(fd);
  subscribers_.erase(fd);
  buffers_.erase(fd);
  ::close(fd);
}

bool RpcServer::write_all(int fd, const std::string& data) {
  size_t sent = 0;
  while (sent < data.size()) {
    ssize_t n = ::write(fd, data.data() + sent, data.size() - sent);
    if (n > 0) {
      sent += static_cast<size_t>(n);
    } else if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
      if (errno == EINTR) continue;
      return false;
    } else {
      return false;
    }
  }
  return true;
}

}  // namespace airgate
