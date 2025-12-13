#pragma once

#include "common/json.hpp"
#include "daemon/event_loop.hpp"

#include <cstdint>
#include <ctime>
#include <deque>
#include <functional>
#include <string>
#include <vector>

namespace airgate {

struct DnsSnoopEntry {
  int64_t ts = 0;
  std::string client_ip;
  std::string dst_ip;
  std::string qname;
  uint16_t qtype = 0;
};

struct TlsSnoopEntry {
  int64_t ts = 0;
  std::string client_ip;
  std::string dst_ip;
  uint16_t dst_port = 0;
  std::string sni;
  std::string tls_version;
};

// Pure packet parsers (host-testable without AF_PACKET).
bool parse_dns_query_packet(const uint8_t* pkt, size_t len, bool is_ethernet,
                            DnsSnoopEntry& out);
bool parse_tls_sni_packet(const uint8_t* pkt, size_t len, bool is_ethernet,
                          TlsSnoopEntry& out);

// Opt-in AF_PACKET engine (zero idle overhead):
// - Bounded .pcap file capture (libpcap v2.4)
// - Zero-disk live pcap streaming over Unix socket (up to 4 streams)
// - Lightweight DNS query snooper (200-entry ring buffer)
// - Lightweight TLS ClientHello SNI snooper (200-entry ring buffer)
class LinuxCapture {
 public:
  using EventCallback = std::function<void(const std::string& type, const Json& data)>;

  LinuxCapture(EventLoop& loop, std::string capture_dir);
  ~LinuxCapture();

  void set_event_callback(EventCallback cb) { event_cb_ = std::move(cb); }

  // File capture
  Json start_file_capture(const std::string& iface, int timeout_sec,
                          int64_t max_bytes, const std::string& custom_path);
  Json stop_file_capture();
  Json capture_status() const;
  Json list_capture_files() const;
  Json delete_capture_file(const std::string& name) const;

  // Zero-disk live binary pcap stream (takes ownership of client_fd)
  bool start_live_stream(int client_fd, const std::string& iface, int snaplen,
                         Json& handshake_result, std::string& err);

  // DNS snooper
  Json start_dns_snoop(const std::string& iface, int timeout_sec);
  Json stop_dns_snoop();
  Json dns_snoop_status() const;
  Json dns_snoop_logs(int limit = 100) const;

  // TLS SNI snooper
  Json start_tls_snoop(const std::string& iface, int timeout_sec);
  Json stop_tls_snoop();
  Json tls_snoop_status() const;
  Json tls_snoop_logs(int limit = 100) const;
  void clear_tls_snoop_logs();

  // Emergency stop all (called on disable / PowerGuard / SIGTERM)
  void stop_all();

 private:
  struct StreamSession {
    int pkt_fd = -1;
    int client_fd = -1;
    std::string iface;
    int snaplen = 65535;
  };

  int open_packet_socket(const std::string& iface, bool& is_ethernet) const;
  void on_file_packet(int fd);
  void on_dns_packet(int fd);
  void on_tls_packet(int fd);
  void on_stream_packet(int pkt_fd);
  void close_stream(int pkt_fd);

  EventLoop& loop_;
  std::string capture_dir_;
  EventCallback event_cb_;

  // File capture state
  int file_pkt_fd_ = -1;
  int file_out_fd_ = -1;
  std::string file_iface_;
  std::string file_path_;
  int64_t file_packets_ = 0;
  int64_t file_bytes_ = 0;
  int64_t file_max_bytes_ = 20 * 1024 * 1024;
  std::time_t file_deadline_ = 0;

  // Live stream sessions (max 4)
  std::vector<StreamSession> streams_;

  // DNS snoop state
  int dns_pkt_fd_ = -1;
  bool dns_is_eth_ = true;
  std::string dns_iface_;
  std::time_t dns_deadline_ = 0;
  std::deque<DnsSnoopEntry> dns_ring_;

  // TLS SNI snoop state
  int tls_pkt_fd_ = -1;
  bool tls_is_eth_ = true;
  std::string tls_iface_;
  std::time_t tls_deadline_ = 0;
  std::deque<TlsSnoopEntry> tls_ring_;
};

}  // namespace airgate
