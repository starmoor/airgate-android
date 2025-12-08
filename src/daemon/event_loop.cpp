#include "daemon/event_loop.hpp"

#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#include <vector>

#ifdef __linux__
#include <sys/epoll.h>
#else
#include <poll.h>
#endif

namespace airgate {

EventLoop::EventLoop() {
#ifdef __linux__
  epoll_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
#endif
  if (::pipe(wake_pipe_) == 0) {
    for (int i = 0; i < 2; ++i) {
      int fl = ::fcntl(wake_pipe_[i], F_GETFL, 0);
      if (fl >= 0) ::fcntl(wake_pipe_[i], F_SETFL, fl | O_NONBLOCK);
      int fdfl = ::fcntl(wake_pipe_[i], F_GETFD, 0);
      if (fdfl >= 0) ::fcntl(wake_pipe_[i], F_SETFD, fdfl | FD_CLOEXEC);
    }
    add_fd(wake_pipe_[0], kReadable, [this](int fd, uint32_t) {
      char drain[64];
      while (::read(fd, drain, sizeof(drain)) > 0) {}
    });
  }
}

EventLoop::~EventLoop() {
  if (wake_pipe_[0] >= 0) {
    remove_fd(wake_pipe_[0]);
    ::close(wake_pipe_[0]);
  }
  if (wake_pipe_[1] >= 0) {
    ::close(wake_pipe_[1]);
  }
#ifdef __linux__
  if (epoll_fd_ >= 0) ::close(epoll_fd_);
#endif
}

bool EventLoop::add_fd(int fd, uint32_t events, FdCallback cb) {
  if (fd < 0) return false;
#ifdef __linux__
  if (epoll_fd_ < 0) return false;
  struct epoll_event ev {};
  ev.data.fd = fd;
  ev.events = ((events & kReadable) ? EPOLLIN : 0) |
              ((events & kWritable) ? EPOLLOUT : 0);
  if (::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &ev) != 0) {
    return false;
  }
#endif
  entries_[fd] = Entry{events, std::move(cb)};
  return true;
}

bool EventLoop::update_fd(int fd, uint32_t events) {
  auto it = entries_.find(fd);
  if (it == entries_.end()) return false;
#ifdef __linux__
  if (epoll_fd_ < 0) return false;
  struct epoll_event ev {};
  ev.data.fd = fd;
  ev.events = ((events & kReadable) ? EPOLLIN : 0) |
              ((events & kWritable) ? EPOLLOUT : 0);
  if (::epoll_ctl(epoll_fd_, EPOLL_CTL_MOD, fd, &ev) != 0) {
    return false;
  }
#endif
  it->second.events = events;
  return true;
}

void EventLoop::remove_fd(int fd) {
  auto it = entries_.find(fd);
  if (it == entries_.end()) return;
#ifdef __linux__
  if (epoll_fd_ >= 0) {
    ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, fd, nullptr);
  }
#endif
  entries_.erase(it);
}

void EventLoop::poll_once(int timeout_ms) {
#ifdef __linux__
  if (epoll_fd_ < 0) return;
  struct epoll_event evs[32];
  int n = ::epoll_wait(epoll_fd_, evs, 32, timeout_ms);
  if (n <= 0) return;
  for (int i = 0; i < n; ++i) {
    int fd = evs[i].data.fd;
    auto it = entries_.find(fd);
    if (it == entries_.end()) continue;
    uint32_t mask = 0;
    if (evs[i].events & (EPOLLIN | EPOLLHUP | EPOLLERR)) mask |= kReadable;
    if (evs[i].events & EPOLLOUT) mask |= kWritable;
    auto cb = it->second.cb;
    if (cb) cb(fd, mask);
  }
#else
  std::vector<struct pollfd> pfds;
  pfds.reserve(entries_.size());
  for (const auto& kv : entries_) {
    struct pollfd p {};
    p.fd = kv.first;
    p.events = static_cast<short>(
        ((kv.second.events & kReadable) ? POLLIN : 0) |
        ((kv.second.events & kWritable) ? POLLOUT : 0));
    pfds.push_back(p);
  }
  if (pfds.empty()) return;
  int n = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), timeout_ms);
  if (n <= 0) return;
  for (const auto& p : pfds) {
    if (p.revents == 0) continue;
    auto it = entries_.find(p.fd);
    if (it == entries_.end()) continue;
    uint32_t mask = 0;
    if (p.revents & (POLLIN | POLLHUP | POLLERR)) mask |= kReadable;
    if (p.revents & POLLOUT) mask |= kWritable;
    auto cb = it->second.cb;
    if (cb) cb(p.fd, mask);
  }
#endif
}

void EventLoop::run() {
  running_.store(true, std::memory_order_release);
  while (running_.load(std::memory_order_acquire)) {
    poll_once(-1);
  }
}

void EventLoop::stop() {
  running_.store(false, std::memory_order_release);
  if (wake_pipe_[1] >= 0) {
    char b = 1;
    ssize_t ignored = ::write(wake_pipe_[1], &b, 1);
    (void)ignored;
  }
}

}  // namespace airgate
