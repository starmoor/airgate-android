#include "daemon/linux_capture.hpp"

#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#endif

namespace airgate {

namespace {
constexpr size_t kMaxRingEntries = 200;
constexpr size_t kMaxStreams = 4;

#pragma pack(push, 1)
struct PcapGlobalHeader {
  uint32_t magic_number = 0xa1b2c3d4u;
  uint16_t version_major = 2;
  uint16_t version_minor = 4;
  int32_t thiszone = 0;
  uint32_t sigfigs = 0;
  uint32_t snaplen = 65535;
  uint32_t network = 1;  // LINKTYPE_ETHERNET
};

struct PcapPacketHeader {
  uint32_t ts_sec = 0;
  uint32_t ts_usec = 0;
  uint32_t incl_len = 0;
  uint32_t orig_len = 0;
};
#pragma pack(pop)

uint16_t rd_be16(const uint8_t* p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

bool extract_l3_ipv4(const uint8_t* pkt, size_t len, bool is_eth,
                     const uint8_t*& ip_hdr, size_t& ip_len) {
  size_t off = 0;
  if (is_eth) {
    if (len < 14) return false;
    uint16_t etype = rd_be16(pkt + 12);
    off = 14;
    if (etype == 0x8100 && len >= 18) {
      etype = rd_be16(pkt + 16);
      off = 18;
    }
    if (etype != 0x0800) return false;
  }
  if (len < off + 20) return false;
  if ((pkt[off] >> 4) != 4) return false;
  size_t ihl = static_cast<size_t>(pkt[off] & 0x0F) * 4;
  if (ihl < 20 || len < off + ihl) return false;
  ip_hdr = pkt + off;
  ip_len = len - off;
  return true;
}

std::string ipv4_str(const uint8_t* p) {
  char buf[INET_ADDRSTRLEN] = {};
  ::inet_ntop(AF_INET, p, buf, sizeof(buf));
  return buf;
}
}  // namespace

bool parse_dns_query_packet(const uint8_t* pkt, size_t len, bool is_ethernet,
                            DnsSnoopEntry& out) {
  const uint8_t* ip = nullptr;
  size_t ip_len = 0;
  if (!extract_l3_ipv4(pkt, len, is_ethernet, ip, ip_len)) return false;
  if (ip[9] != 17) return false;  // UDP
  size_t ihl = static_cast<size_t>(ip[0] & 0x0F) * 4;
  if (ip_len < ihl + 8 + 12) return false;

  const uint8_t* udp = ip + ihl;
  uint16_t dst_port = rd_be16(udp + 2);
  if (dst_port != 53) return false;

  const uint8_t* dns = udp + 8;
  size_t dns_len = ip_len - ihl - 8;
  if (dns_len < 12) return false;
  // QR bit == 0 (query), QDCOUNT >= 1
  if ((dns[2] & 0x80) != 0) return false;
  uint16_t qdcount = rd_be16(dns + 4);
  if (qdcount == 0) return false;

  // Parse QNAME labels
  size_t pos = 12;
  std::string qname;
  while (pos < dns_len) {
    uint8_t lab = dns[pos++];
    if (lab == 0) break;
    if ((lab & 0xC0) != 0 || pos + lab > dns_len) return false;
    if (!qname.empty()) qname.push_back('.');
    qname.append(reinterpret_cast<const char*>(dns + pos), lab);
    pos += lab;
  }
  if (qname.empty() || pos + 4 > dns_len) return false;

  out.ts = static_cast<int64_t>(std::time(nullptr));
  out.client_ip = ipv4_str(ip + 12);
  out.dst_ip = ipv4_str(ip + 16);
  out.qname = std::move(qname);
  out.qtype = rd_be16(dns + pos);
  return true;
}

bool parse_tls_sni_packet(const uint8_t* pkt, size_t len, bool is_ethernet,
                          TlsSnoopEntry& out) {
  const uint8_t* ip = nullptr;
  size_t ip_len = 0;
  if (!extract_l3_ipv4(pkt, len, is_ethernet, ip, ip_len)) return false;
  if (ip[9] != 6) return false;  // TCP
  size_t ihl = static_cast<size_t>(ip[0] & 0x0F) * 4;
  if (ip_len < ihl + 20) return false;

  const uint8_t* tcp = ip + ihl;
  size_t tcp_hlen = static_cast<size_t>((tcp[12] >> 4) & 0x0F) * 4;
  if (tcp_hlen < 20 || ip_len < ihl + tcp_hlen + 43) return false;

  const uint8_t* tls = tcp + tcp_hlen;
  size_t tls_len = ip_len - ihl - tcp_hlen;

  // TLS Handshake record (0x16), ClientHello (0x01)
  if (tls[0] != 0x16 || tls[1] != 0x03 || tls[5] != 0x01) return false;

  size_t pos = 5 + 4;  // record(5) + handshake header(4)
  if (pos + 2 + 32 + 1 > tls_len) return false;
  uint16_t client_ver = rd_be16(tls + pos);
  pos += 2 + 32;  // version + random

  // Session ID
  uint8_t sid_len = tls[pos++];
  if (pos + sid_len + 2 > tls_len) return false;
  pos += sid_len;

  // Cipher suites
  uint16_t cs_len = rd_be16(tls + pos);
  pos += 2;
  if (pos + cs_len + 1 > tls_len) return false;
  pos += cs_len;

  // Compression methods
  uint8_t comp_len = tls[pos++];
  if (pos + comp_len + 2 > tls_len) return false;
  pos += comp_len;

  // Extensions
  uint16_t ext_total = rd_be16(tls + pos);
  pos += 2;
  size_t ext_end = pos + ext_total;
  if (ext_end > tls_len) ext_end = tls_len;

  std::string sni;
  bool has_tls13 = false;
  while (pos + 4 <= ext_end) {
    uint16_t ext_type = rd_be16(tls + pos);
    uint16_t ext_len = rd_be16(tls + pos + 2);
    pos += 4;
    if (pos + ext_len > ext_end) break;

    if (ext_type == 0x0000 && ext_len >= 5) {  // server_name
      uint16_t list_len = rd_be16(tls + pos);
      size_t p = pos + 2;
      size_t end = std::min(pos + ext_len, p + list_len);
      while (p + 3 <= end) {
        uint8_t name_type = tls[p++];
        uint16_t name_len = rd_be16(tls + p);
        p += 2;
        if (p + name_len > end) break;
        if (name_type == 0x00) {
          sni.assign(reinterpret_cast<const char*>(tls + p), name_len);
          break;
        }
        p += name_len;
      }
    } else if (ext_type == 0x002b && ext_len >= 3) {  // supported_versions
      for (size_t k = pos + 1; k + 1 < pos + ext_len; k += 2) {
        if (rd_be16(tls + k) == 0x0304) has_tls13 = true;
      }
    }
    pos += ext_len;
  }

  if (sni.empty()) return false;

  out.ts = static_cast<int64_t>(std::time(nullptr));
  out.client_ip = ipv4_str(ip + 12);
  out.dst_ip = ipv4_str(ip + 16);
  out.dst_port = rd_be16(tcp + 2);
  out.sni = std::move(sni);
  if (has_tls13) out.tls_version = "TLS 1.3";
  else if (client_ver == 0x0303) out.tls_version = "TLS 1.2";
  else if (client_ver == 0x0302) out.tls_version = "TLS 1.1";
  else out.tls_version = "TLS 1.0";
  return true;
}

LinuxCapture::LinuxCapture(EventLoop& loop, std::string capture_dir)
    : loop_(loop), capture_dir_(std::move(capture_dir)) {}

LinuxCapture::~LinuxCapture() {
  stop_all();
}

int LinuxCapture::open_packet_socket(const std::string& iface, bool& is_ethernet) const {
  is_ethernet = !(iface.rfind("tun", 0) == 0 || iface.rfind("wg", 0) == 0 ||
                  iface.rfind("tailscale", 0) == 0);
#ifdef __linux__
  int fd = ::socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ALL));
  if (fd < 0) return -1;

  if (!iface.empty()) {
    unsigned int ifindex = ::if_nametoindex(iface.c_str());
    if (ifindex == 0) {
      ::close(fd);
      return -1;
    }
    struct sockaddr_ll sll {};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = static_cast<int>(ifindex);
    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&sll), sizeof(sll)) != 0) {
      ::close(fd);
      return -1;
    }
  }
  return fd;
#else
  (void)iface;
  return -1;
#endif
}

Json LinuxCapture::start_file_capture(const std::string& iface, int timeout_sec,
                                      int64_t max_bytes, const std::string& custom_path) {
  stop_file_capture();
  if (timeout_sec <= 0 || timeout_sec > 600) timeout_sec = 60;
  if (max_bytes <= 0) max_bytes = 20 * 1024 * 1024;

  bool is_eth = true;
  int pkt_fd = open_packet_socket(iface, is_eth);
  if (pkt_fd < 0) {
    Json err = Json::object();
    err["active"] = false;
    err["error"] = "failed to open AF_PACKET on " + iface;
    return err;
  }

  ::mkdir(capture_dir_.c_str(), 0750);
  std::string out_path = custom_path;
  if (out_path.empty()) {
    out_path = capture_dir_ + "/airgate-" + std::to_string(std::time(nullptr)) + ".pcap";
  }
  int out_fd = ::open(out_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
  if (out_fd < 0) {
    ::close(pkt_fd);
    Json err = Json::object();
    err["active"] = false;
    err["error"] = "failed to create pcap file";
    return err;
  }

  PcapGlobalHeader gh;
  gh.network = is_eth ? 1u : 101u;  // 1=Ethernet, 101=Raw IP
  ssize_t wn = ::write(out_fd, &gh, sizeof(gh));

  file_pkt_fd_ = pkt_fd;
  file_out_fd_ = out_fd;
  file_iface_ = iface;
  file_path_ = out_path;
  file_packets_ = 0;
  file_bytes_ = (wn > 0) ? wn : 0;
  file_max_bytes_ = max_bytes;
  file_deadline_ = std::time(nullptr) + timeout_sec;

  loop_.add_fd(file_pkt_fd_, EventLoop::kReadable,
               [this](int fd, uint32_t) { on_file_packet(fd); });

  if (event_cb_) event_cb_("capture.started", capture_status());
  return capture_status();
}

void LinuxCapture::on_file_packet(int fd) {
  uint8_t buf[65536];
  while (true) {
    ssize_t n = ::recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n <= 0) break;
    if (std::time(nullptr) >= file_deadline_ || file_bytes_ + n + 16 > file_max_bytes_) {
      stop_file_capture();
      return;
    }
    struct timeval tv {};
    ::gettimeofday(&tv, nullptr);
    PcapPacketHeader ph;
    ph.ts_sec = static_cast<uint32_t>(tv.tv_sec);
    ph.ts_usec = static_cast<uint32_t>(tv.tv_usec);
    ph.incl_len = static_cast<uint32_t>(n);
    ph.orig_len = static_cast<uint32_t>(n);
    ssize_t w1 = ::write(file_out_fd_, &ph, sizeof(ph));
    ssize_t w2 = ::write(file_out_fd_, buf, static_cast<size_t>(n));
    if (w1 > 0 && w2 > 0) {
      file_bytes_ += (w1 + w2);
      ++file_packets_;
    }
  }
}

Json LinuxCapture::stop_file_capture() {
  bool was_active = (file_pkt_fd_ >= 0);
  if (file_pkt_fd_ >= 0) {
    loop_.remove_fd(file_pkt_fd_);
    ::close(file_pkt_fd_);
    file_pkt_fd_ = -1;
  }
  if (file_out_fd_ >= 0) {
    ::close(file_out_fd_);
    file_out_fd_ = -1;
  }
  Json st = capture_status();
  if (was_active && event_cb_) event_cb_("capture.stopped", st);
  return st;
}

Json LinuxCapture::capture_status() const {
  Json out = Json::object();
  out["active"] = (file_pkt_fd_ >= 0);
  out["interface"] = file_iface_;
  out["output_path"] = file_path_;
  out["packets"] = file_packets_;
  out["bytes"] = file_bytes_;
  out["active_streams"] = static_cast<int64_t>(streams_.size());
  return out;
}

Json LinuxCapture::list_capture_files() const {
  Json arr = Json::array();
  DIR* dir = ::opendir(capture_dir_.c_str());
  if (dir) {
    struct dirent* ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr) {
      std::string name = ent->d_name;
      if (name.size() > 5 && name.substr(name.size() - 5) == ".pcap") {
        std::string full = capture_dir_ + "/" + name;
        struct stat st {};
        if (::stat(full.c_str(), &st) == 0) {
          Json f = Json::object();
          f["name"] = name;
          f["path"] = full;
          f["bytes"] = static_cast<int64_t>(st.st_size);
          f["mtime"] = static_cast<int64_t>(st.st_mtime);
          arr.push_back(std::move(f));
        }
      }
    }
    ::closedir(dir);
  }
  Json out = Json::object();
  out["files"] = std::move(arr);
  return out;
}

Json LinuxCapture::delete_capture_file(const std::string& name) const {
  Json out = Json::object();
  if (name.empty() || name.find('/') != std::string::npos || name.find("..") != std::string::npos) {
    out["ok"] = false;
    out["error"] = "invalid filename";
    return out;
  }
  std::string full = capture_dir_ + "/" + name;
  out["ok"] = (::unlink(full.c_str()) == 0);
  out["name"] = name;
  return out;
}

bool LinuxCapture::start_live_stream(int client_fd, const std::string& iface, int snaplen,
                                     Json& handshake_result, std::string& err) {
  if (streams_.size() >= kMaxStreams) {
    err = "max concurrent pcap streams reached (4)";
    return false;
  }
  if (snaplen <= 64 || snaplen > 65535) snaplen = 65535;
  bool is_eth = true;
  int pkt_fd = open_packet_socket(iface, is_eth);
  if (pkt_fd < 0) {
    err = "failed to open AF_PACKET on " + iface;
    return false;
  }

  uint32_t dlt = is_eth ? 1u : 101u;
  handshake_result = Json::object();
  handshake_result["streaming"] = true;
  handshake_result["interface"] = iface;
  handshake_result["dlt"] = static_cast<int64_t>(dlt);
  handshake_result["snaplen"] = snaplen;

  StreamSession sess;
  sess.pkt_fd = pkt_fd;
  sess.client_fd = client_fd;
  sess.iface = iface;
  sess.snaplen = snaplen;
  streams_.push_back(sess);

  // Send 24-byte libpcap global header right after RPC server writes handshake line
  // Note: caller writes JSON handshake line first, then packets flow on next epoll tick.
  // We write the global header lazily on first packet or immediately via helper.
  loop_.add_fd(pkt_fd, EventLoop::kReadable,
               [this, dlt](int fd, uint32_t) {
                 // Write global header once per stream by checking snaplen > 0 trick
                 for (auto& s : streams_) {
                   if (s.pkt_fd == fd && s.snaplen > 0) {
                     PcapGlobalHeader gh;
                     gh.snaplen = static_cast<uint32_t>(s.snaplen);
                     gh.network = dlt;
                     if (::write(s.client_fd, &gh, sizeof(gh)) != static_cast<ssize_t>(sizeof(gh))) {
                       close_stream(fd);
                       return;
                     }
                     s.snaplen = -s.snaplen;  // mark header sent
                     break;
                   }
                 }
                 on_stream_packet(fd);
               });
  return true;
}

void LinuxCapture::on_stream_packet(int pkt_fd) {
  int client_fd = -1;
  int max_len = 65535;
  for (const auto& s : streams_) {
    if (s.pkt_fd == pkt_fd) {
      client_fd = s.client_fd;
      max_len = s.snaplen < 0 ? -s.snaplen : s.snaplen;
      break;
    }
  }
  if (client_fd < 0) return;

  uint8_t buf[65536];
  while (true) {
    ssize_t n = ::recv(pkt_fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n <= 0) break;
    uint32_t cap = static_cast<uint32_t>(n > max_len ? max_len : n);
    struct timeval tv {};
    ::gettimeofday(&tv, nullptr);
    PcapPacketHeader ph;
    ph.ts_sec = static_cast<uint32_t>(tv.tv_sec);
    ph.ts_usec = static_cast<uint32_t>(tv.tv_usec);
    ph.incl_len = cap;
    ph.orig_len = static_cast<uint32_t>(n);
    if (::write(client_fd, &ph, sizeof(ph)) != static_cast<ssize_t>(sizeof(ph)) ||
        ::write(client_fd, buf, cap) != static_cast<ssize_t>(cap)) {
      close_stream(pkt_fd);
      return;
    }
  }
}

void LinuxCapture::close_stream(int pkt_fd) {
  for (auto it = streams_.begin(); it != streams_.end(); ++it) {
    if (it->pkt_fd == pkt_fd) {
      loop_.remove_fd(it->pkt_fd);
      ::close(it->pkt_fd);
      ::close(it->client_fd);
      streams_.erase(it);
      return;
    }
  }
}

Json LinuxCapture::start_dns_snoop(const std::string& iface, int timeout_sec) {
  stop_dns_snoop();
  if (timeout_sec <= 0 || timeout_sec > 1800) timeout_sec = 300;
  int fd = open_packet_socket(iface, dns_is_eth_);
  if (fd < 0) {
    Json err = Json::object();
    err["active"] = false;
    err["error"] = "failed to open AF_PACKET for dns_snoop on " + iface;
    return err;
  }
  dns_pkt_fd_ = fd;
  dns_iface_ = iface;
  dns_deadline_ = std::time(nullptr) + timeout_sec;
  loop_.add_fd(dns_pkt_fd_, EventLoop::kReadable,
               [this](int f, uint32_t) { on_dns_packet(f); });
  if (event_cb_) event_cb_("dns_snoop.started", dns_snoop_status());
  return dns_snoop_status();
}

void LinuxCapture::on_dns_packet(int fd) {
  uint8_t buf[2048];
  while (true) {
    ssize_t n = ::recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n <= 0) break;
    if (std::time(nullptr) >= dns_deadline_) {
      stop_dns_snoop();
      return;
    }
    DnsSnoopEntry entry;
    if (parse_dns_query_packet(buf, static_cast<size_t>(n), dns_is_eth_, entry)) {
      if (dns_ring_.size() >= kMaxRingEntries) dns_ring_.pop_front();
      dns_ring_.push_back(entry);
      if (event_cb_) {
        Json ev = Json::object();
        ev["client_ip"] = entry.client_ip;
        ev["qname"] = entry.qname;
        ev["qtype"] = static_cast<int64_t>(entry.qtype);
        event_cb_("dns_snoop.query", ev);
      }
    }
  }
}

Json LinuxCapture::stop_dns_snoop() {
  bool was_active = (dns_pkt_fd_ >= 0);
  if (dns_pkt_fd_ >= 0) {
    loop_.remove_fd(dns_pkt_fd_);
    ::close(dns_pkt_fd_);
    dns_pkt_fd_ = -1;
  }
  Json st = dns_snoop_status();
  if (was_active && event_cb_) event_cb_("dns_snoop.stopped", st);
  return st;
}

Json LinuxCapture::dns_snoop_status() const {
  Json out = Json::object();
  out["active"] = (dns_pkt_fd_ >= 0);
  out["interface"] = dns_iface_;
  out["count"] = static_cast<int64_t>(dns_ring_.size());
  return out;
}

Json LinuxCapture::dns_snoop_logs(int limit) const {
  Json logs = Json::array();
  int start = static_cast<int>(dns_ring_.size()) - limit;
  if (start < 0) start = 0;
  for (size_t i = static_cast<size_t>(start); i < dns_ring_.size(); ++i) {
    const auto& e = dns_ring_[i];
    Json o = Json::object();
    o["ts"] = e.ts;
    o["client_ip"] = e.client_ip;
    o["dst_ip"] = e.dst_ip;
    o["qname"] = e.qname;
    o["qtype"] = static_cast<int64_t>(e.qtype);
    logs.push_back(std::move(o));
  }
  Json out = Json::object();
  out["status"] = dns_snoop_status();
  out["logs"] = std::move(logs);
  return out;
}

Json LinuxCapture::start_tls_snoop(const std::string& iface, int timeout_sec) {
  stop_tls_snoop();
  if (timeout_sec <= 0 || timeout_sec > 1800) timeout_sec = 300;
  int fd = open_packet_socket(iface, tls_is_eth_);
  if (fd < 0) {
    Json err = Json::object();
    err["active"] = false;
    err["error"] = "failed to open AF_PACKET for tls_snoop on " + iface;
    return err;
  }
  tls_pkt_fd_ = fd;
  tls_iface_ = iface;
  tls_deadline_ = std::time(nullptr) + timeout_sec;
  loop_.add_fd(tls_pkt_fd_, EventLoop::kReadable,
               [this](int f, uint32_t) { on_tls_packet(f); });
  if (event_cb_) event_cb_("tls_snoop.started", tls_snoop_status());
  return tls_snoop_status();
}

void LinuxCapture::on_tls_packet(int fd) {
  uint8_t buf[4096];
  while (true) {
    ssize_t n = ::recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n <= 0) break;
    if (std::time(nullptr) >= tls_deadline_) {
      stop_tls_snoop();
      return;
    }
    TlsSnoopEntry entry;
    if (parse_tls_sni_packet(buf, static_cast<size_t>(n), tls_is_eth_, entry)) {
      if (tls_ring_.size() >= kMaxRingEntries) tls_ring_.pop_front();
      tls_ring_.push_back(entry);
      if (event_cb_) {
        Json ev = Json::object();
        ev["client_ip"] = entry.client_ip;
        ev["dst_ip"] = entry.dst_ip;
        ev["dst_port"] = static_cast<int64_t>(entry.dst_port);
        ev["sni"] = entry.sni;
        ev["tls_version"] = entry.tls_version;
        event_cb_("tls_snoop.hello", ev);
      }
    }
  }
}

Json LinuxCapture::stop_tls_snoop() {
  bool was_active = (tls_pkt_fd_ >= 0);
  if (tls_pkt_fd_ >= 0) {
    loop_.remove_fd(tls_pkt_fd_);
    ::close(tls_pkt_fd_);
    tls_pkt_fd_ = -1;
  }
  Json st = tls_snoop_status();
  if (was_active && event_cb_) event_cb_("tls_snoop.stopped", st);
  return st;
}

Json LinuxCapture::tls_snoop_status() const {
  Json out = Json::object();
  out["active"] = (tls_pkt_fd_ >= 0);
  out["interface"] = tls_iface_;
  out["count"] = static_cast<int64_t>(tls_ring_.size());
  return out;
}

Json LinuxCapture::tls_snoop_logs(int limit) const {
  Json logs = Json::array();
  int start = static_cast<int>(tls_ring_.size()) - limit;
  if (start < 0) start = 0;
  for (size_t i = static_cast<size_t>(start); i < tls_ring_.size(); ++i) {
    const auto& e = tls_ring_[i];
    Json o = Json::object();
    o["ts"] = e.ts;
    o["client_ip"] = e.client_ip;
    o["dst_ip"] = e.dst_ip;
    o["dst_port"] = static_cast<int64_t>(e.dst_port);
    o["sni"] = e.sni;
    o["tls_version"] = e.tls_version;
    logs.push_back(std::move(o));
  }
  Json out = Json::object();
  out["status"] = tls_snoop_status();
  out["logs"] = std::move(logs);
  return out;
}

void LinuxCapture::clear_tls_snoop_logs() {
  tls_ring_.clear();
}

void LinuxCapture::stop_all() {
  stop_file_capture();
  stop_dns_snoop();
  stop_tls_snoop();
  while (!streams_.empty()) {
    close_stream(streams_.back().pkt_fd);
  }
}

}  // namespace airgate
