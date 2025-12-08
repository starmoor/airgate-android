#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>

namespace airgate {

// Ultra-lightweight single-threaded event loop.
// Uses epoll on Linux/Android and poll on macOS host tests.
// Blocks indefinitely when no timers are armed (0% CPU, 0 wakeups/sec).
class EventLoop {
 public:
  static constexpr uint32_t kReadable = 1u << 0;
  static constexpr uint32_t kWritable = 1u << 1;

  using FdCallback = std::function<void(int fd, uint32_t events)>;

  EventLoop();
  ~EventLoop();

  EventLoop(const EventLoop&) = delete;
  EventLoop& operator=(const EventLoop&) = delete;

  bool add_fd(int fd, uint32_t events, FdCallback cb);
  bool update_fd(int fd, uint32_t events);
  void remove_fd(int fd);

  // Run one iteration (timeout_ms = -1 blocks indefinitely until an fd is ready).
  void poll_once(int timeout_ms = -1);
  void run();
  void stop();

 private:
  struct Entry {
    uint32_t events = 0;
    FdCallback cb;
  };

#ifdef __linux__
  int epoll_fd_ = -1;
#endif
  int wake_pipe_[2] = {-1, -1};
  std::atomic<bool> running_{false};
  std::map<int, Entry> entries_;
};

}  // namespace airgate
