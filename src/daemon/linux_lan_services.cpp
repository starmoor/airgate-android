#include "daemon/linux_lan_services.hpp"
#include "daemon/net_driver.hpp"

#include <arpa/inet.h>
#include <cctype>
#include <chrono>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <net/if.h>
#include <sstream>
#include <sys/socket.h>
#include <unistd.h>

namespace airgate {

namespace {
uint16_t rd_be16(const uint8_t* p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

void set_nb_cloexec(int fd) {
  int fl = ::fcntl(fd, F_GETFL, 0);
  if (fl >= 0) ::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
  int fdfl = ::fcntl(fd, F_GETFD, 0);
  if (fdfl >= 0) ::fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
}

std::string to_lower(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

bool extract_dns_qname(const uint8_t* pkt, size_t len, std::string& qname,
                       uint16_t& qtype, size_t& question_end) {
  if (len < 12) return false;
  if ((pkt[2] & 0x80) != 0) return false;
  if (rd_be16(pkt + 4) == 0) return false;
  size_t pos = 12;
  qname.clear();
  while (pos < len) {
    uint8_t lab = pkt[pos++];
    if (lab == 0) break;
    if ((lab & 0xC0) != 0 || pos + lab > len) return false;
    if (!qname.empty()) qname.push_back('.');
    qname.append(reinterpret_cast<const char*>(pkt + pos), lab);
    pos += lab;
  }
  if (qname.empty() || pos + 4 > len) return false;
  qtype = rd_be16(pkt + pos);
  question_end = pos + 4;
  return true;
}

uint64_t fnv1a64(const uint8_t* data, size_t len) {
  uint64_t h = 14695981039346656037ULL;
  for (size_t i = 0; i < len; ++i) {
    h ^= data[i];
    h *= 1099511628211ULL;
  }
  return h;
}

int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}
}  // namespace

bool build_local_dns_a_response(const uint8_t* query, size_t qlen,
                                const std::string& ipv4,
                                std::vector<uint8_t>& response) {
  std::string qname;
  uint16_t qtype = 0;
  size_t qend = 0;
  if (!extract_dns_qname(query, qlen, qname, qtype, qend)) return false;

  struct in_addr addr {};
  if (::inet_pton(AF_INET, ipv4.c_str(), &addr) != 1) return false;

  response.assign(query, query + qend);
  // Flags: QR=1, AA=1, RD=copied, RA=1, RCODE=0
  response[2] = static_cast<uint8_t>(0x84 | (query[2] & 0x01));
  response[3] = 0x80;
  response[6] = 0x00;
  response[7] = 0x01;  // ANCOUNT = 1
  response[8] = 0x00;
  response[9] = 0x00;
  response[10] = 0x00;
  response[11] = 0x00;

  // Answer RR: pointer to offset 12 (0xC00C), TYPE A, CLASS IN, TTL 60s, RDLEN 4
  const uint8_t ans_hdr[12] = {
      0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
      0x00, 0x00, 0x00, 0x3C, 0x00, 0x04
  };
  response.insert(response.end(), ans_hdr, ans_hdr + 12);
  const auto* ipb = reinterpret_cast<const uint8_t*>(&addr.s_addr);
  response.insert(response.end(), ipb, ipb + 4);
  return true;
}

LinuxLanServices::LinuxLanServices(EventLoop& loop) : loop_(loop) {}

LinuxLanServices::~LinuxLanServices() {
  stop_all();
}

void LinuxLanServices::reconcile(const Json& config,
                                 const std::string& downstream_if,
                                 const std::string& uplink_if) {
  bool enabled = config.get("enabled").as_bool(false);
  if (!enabled || downstream_if.empty()) {
    stop_all();
    return;
  }

  // 1. Local .lan DNS
  const Json& ldns = config.get("local_dns");
  if (ldns.get("enabled").as_bool(false)) {
    int port = static_cast<int>(ldns.get("listen_port").as_int(5354));
    std::string domain = to_lower(ldns.get("domain").as_string("lan"));
    std::string upstream = ldns.get("upstream").as_string("223.5.5.5");
    std::map<std::string, std::string> hosts;
    for (const auto& kv : ldns.get("hosts").as_object()) {
      if (kv.second.is_string()) hosts[to_lower(kv.first)] = kv.second.as_string();
    }
    start_local_dns(port, domain, upstream, hosts);
  } else {
    stop_local_dns();
  }

  // 2. mDNS reflector
  if (config.get("network").get("mdns_reflector_enabled").as_bool(false) &&
      !uplink_if.empty()) {
    start_mdns(downstream_if, uplink_if);
  } else {
    stop_mdns();
  }

  // 3. NAT-PMP
  if (config.get("natpmp").get("enabled").as_bool(false) && !uplink_if.empty()) {
    start_natpmp(uplink_if);
  } else {
    stop_natpmp();
  }
}

void LinuxLanServices::stop_all() {
  stop_local_dns();
  stop_mdns();
  stop_natpmp();
#ifdef __linux__
  for (const auto& p : attached_bridge_members_) {
    run_exec({"ip", "link", "set", p.second, "nomaster"});
  }
#endif
  attached_bridge_members_.clear();
}

void LinuxLanServices::start_local_dns(int port, const std::string& domain,
                                       const std::string& upstream,
                                       const std::map<std::string, std::string>& hosts) {
  dns_domain_ = domain;
  dns_upstream_ = upstream;
  dns_hosts_ = hosts;
  if (dns_fd_ >= 0 && dns_port_ == port) return;
  stop_local_dns();

  int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return;
  int yes = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
  set_nb_cloexec(fd);

  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(static_cast<uint16_t>(port));
  if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return;
  }
  dns_fd_ = fd;
  dns_port_ = port;
  loop_.add_fd(dns_fd_, EventLoop::kReadable,
               [this](int f, uint32_t) { on_local_dns_readable(f); });
}

void LinuxLanServices::stop_local_dns() {
  if (dns_fd_ >= 0) {
    loop_.remove_fd(dns_fd_);
    ::close(dns_fd_);
    dns_fd_ = -1;
  }
}

void LinuxLanServices::on_local_dns_readable(int fd) {
  uint8_t buf[1500];
  struct sockaddr_in peer {};
  socklen_t plen = sizeof(peer);
  while (true) {
    ssize_t n = ::recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT,
                           reinterpret_cast<struct sockaddr*>(&peer), &plen);
    if (n <= 0) break;

    std::string qname;
    uint16_t qtype = 0;
    size_t qend = 0;
    if (!extract_dns_qname(buf, static_cast<size_t>(n), qname, qtype, qend)) continue;

    std::string lq = to_lower(qname);
    std::string suffix = "." + dns_domain_;
    std::string matched_ip;
    auto it = dns_hosts_.find(lq);
    if (it != dns_hosts_.end()) {
      matched_ip = it->second;
    } else if (lq.size() > suffix.size() &&
               lq.substr(lq.size() - suffix.size()) == suffix) {
      std::string short_host = lq.substr(0, lq.size() - suffix.size());
      auto sit = dns_hosts_.find(short_host);
      if (sit != dns_hosts_.end()) matched_ip = sit->second;
    }

    if (!matched_ip.empty() && qtype == 1) {
      std::vector<uint8_t> resp;
      if (build_local_dns_a_response(buf, static_cast<size_t>(n), matched_ip, resp)) {
        ::sendto(fd, resp.data(), resp.size(), 0,
                 reinterpret_cast<struct sockaddr*>(&peer), plen);
        ++dns_local_hits_;
        continue;
      }
    }

    // Forward unknown query to upstream DNS (bounded 300ms non-blocking exchange)
    int ufd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (ufd >= 0) {
      struct timeval tv {0, 300000};
      ::setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      struct sockaddr_in up {};
      up.sin_family = AF_INET;
      up.sin_port = htons(53);
      ::inet_pton(AF_INET, dns_upstream_.c_str(), &up.sin_addr);
      ::sendto(ufd, buf, static_cast<size_t>(n), 0,
               reinterpret_cast<struct sockaddr*>(&up), sizeof(up));
      uint8_t rbuf[1500];
      ssize_t rn = ::recv(ufd, rbuf, sizeof(rbuf), 0);
      ::close(ufd);
      if (rn > 0) {
        ::sendto(fd, rbuf, static_cast<size_t>(rn), 0,
                 reinterpret_cast<struct sockaddr*>(&peer), plen);
        ++dns_forwarded_;
      }
    }
  }
}

void LinuxLanServices::start_mdns(const std::string& down_if, const std::string& up_if) {
  if (mdns_fd_ >= 0 && mdns_down_if_ == down_if && mdns_up_if_ == up_if) return;
  stop_mdns();

  int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return;
  int yes = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
  set_nb_cloexec(fd);

  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(5353);
  if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return;
  }

  struct ip_mreq mreq {};
  ::inet_pton(AF_INET, "224.0.0.251", &mreq.imr_multiaddr);
  mreq.imr_interface.s_addr = htonl(INADDR_ANY);
  ::setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));

  mdns_fd_ = fd;
  mdns_down_if_ = down_if;
  mdns_up_if_ = up_if;
  loop_.add_fd(mdns_fd_, EventLoop::kReadable,
               [this](int f, uint32_t) { on_mdns_readable(f); });
}

void LinuxLanServices::stop_mdns() {
  if (mdns_fd_ >= 0) {
    loop_.remove_fd(mdns_fd_);
    ::close(mdns_fd_);
    mdns_fd_ = -1;
  }
  mdns_recent_hashes_.clear();
}

void LinuxLanServices::on_mdns_readable(int fd) {
  uint8_t buf[2048];
  int64_t now = now_ms();
  while (true) {
    ssize_t n = ::recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n <= 0) break;
    uint64_t h = fnv1a64(buf, static_cast<size_t>(n));
    auto it = mdns_recent_hashes_.find(h);
    if (it != mdns_recent_hashes_.end() && (now - it->second) < 500) {
      continue;  // 500ms loop prevention
    }
    mdns_recent_hashes_[h] = now;
    if (mdns_recent_hashes_.size() > 256) mdns_recent_hashes_.clear();

    struct sockaddr_in mcast {};
    mcast.sin_family = AF_INET;
    mcast.sin_port = htons(5353);
    ::inet_pton(AF_INET, "224.0.0.251", &mcast.sin_addr);
    ::sendto(fd, buf, static_cast<size_t>(n), 0,
             reinterpret_cast<struct sockaddr*>(&mcast), sizeof(mcast));
    ++mdns_reflected_;
  }
}

void LinuxLanServices::start_natpmp(const std::string& external_if) {
  natpmp_ext_if_ = external_if;
  if (natpmp_fd_ >= 0) return;

  int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return;
  int yes = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
  set_nb_cloexec(fd);

  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(5351);
  if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return;
  }
  natpmp_fd_ = fd;
  loop_.add_fd(natpmp_fd_, EventLoop::kReadable,
               [this](int f, uint32_t) { on_natpmp_readable(f); });
}

void LinuxLanServices::stop_natpmp() {
  if (natpmp_fd_ >= 0) {
    loop_.remove_fd(natpmp_fd_);
    ::close(natpmp_fd_);
    natpmp_fd_ = -1;
  }
  clear_natpmp_leases();
}

void LinuxLanServices::clear_natpmp_leases() {
#ifdef __linux__
  for (const auto& l : natpmp_leases_) {
    run_exec({"iptables", "-w", "2", "-t", "nat", "-D", "AIRGATE_PREROUTING",
              "-i", natpmp_ext_if_, "-p", l.proto,
              "--dport", std::to_string(l.external_port),
              "-j", "DNAT", "--to-destination",
              l.client_ip + ":" + std::to_string(l.internal_port)});
  }
#endif
  natpmp_leases_.clear();
}

void LinuxLanServices::on_natpmp_readable(int fd) {
  uint8_t buf[64];
  struct sockaddr_in peer {};
  socklen_t plen = sizeof(peer);
  while (true) {
    ssize_t n = ::recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT,
                           reinterpret_cast<struct sockaddr*>(&peer), &plen);
    if (n < 2) break;
    if (buf[0] != 0) continue;  // RFC 6886 NAT-PMP v0

    uint8_t op = buf[1];
    char client_ip[INET_ADDRSTRLEN] = {};
    ::inet_ntop(AF_INET, &peer.sin_addr, client_ip, sizeof(client_ip));

    if ((op == 1 || op == 2) && n >= 12) {  // 1=UDP, 2=TCP
      std::string proto = (op == 1) ? "udp" : "tcp";
      uint16_t int_port = rd_be16(buf + 4);
      uint16_t ext_port = rd_be16(buf + 6);
      if (ext_port == 0) ext_port = int_port;
      uint32_t lifetime =
          (static_cast<uint32_t>(buf[8]) << 24) | (static_cast<uint32_t>(buf[9]) << 16) |
          (static_cast<uint32_t>(buf[10]) << 8) | buf[11];
      if (lifetime > 7200) lifetime = 7200;

      if (lifetime > 0 && natpmp_leases_.size() < 64) {
        NatPmpLease lease{client_ip, proto, int_port, ext_port,
                          static_cast<int64_t>(std::time(nullptr)) + lifetime};
        natpmp_leases_.push_back(lease);
#ifdef __linux__
        run_exec({"iptables", "-w", "2", "-t", "nat", "-A", "AIRGATE_PREROUTING",
                  "-i", natpmp_ext_if_, "-p", proto,
                  "--dport", std::to_string(ext_port),
                  "-j", "DNAT", "--to-destination",
                  std::string(client_ip) + ":" + std::to_string(int_port)});
#endif
      }

      uint8_t resp[16] = {};
      resp[0] = 0;
      resp[1] = static_cast<uint8_t>(128 + op);
      resp[8] = static_cast<uint8_t>(int_port >> 8);
      resp[9] = static_cast<uint8_t>(int_port & 0xFF);
      resp[10] = static_cast<uint8_t>(ext_port >> 8);
      resp[11] = static_cast<uint8_t>(ext_port & 0xFF);
      resp[12] = static_cast<uint8_t>((lifetime >> 24) & 0xFF);
      resp[13] = static_cast<uint8_t>((lifetime >> 16) & 0xFF);
      resp[14] = static_cast<uint8_t>((lifetime >> 8) & 0xFF);
      resp[15] = static_cast<uint8_t>(lifetime & 0xFF);
      ::sendto(fd, resp, sizeof(resp), 0,
               reinterpret_cast<struct sockaddr*>(&peer), plen);
    }
  }
}

Json LinuxLanServices::local_dns_status(const Json& config) const {
  const Json& ldns = config.get("local_dns");
  Json out = Json::object();
  out["enabled"] = ldns.get("enabled").as_bool(false);
  out["active"] = (dns_fd_ >= 0);
  out["domain"] = dns_domain_;
  out["listen_port"] = dns_port_;
  out["upstream"] = dns_upstream_;
  out["host_count"] = static_cast<int64_t>(dns_hosts_.size());
  out["hosts"] = ldns.get("hosts");
  out["local_hits"] = dns_local_hits_;
  out["forwarded_queries"] = dns_forwarded_;
  return out;
}

Json LinuxLanServices::mdns_status(const Json& config) const {
  Json out = Json::object();
  out["enabled"] = config.get("network").get("mdns_reflector_enabled").as_bool(false);
  out["active"] = (mdns_fd_ >= 0);
  out["downstream_if"] = mdns_down_if_;
  out["uplink_if"] = mdns_up_if_;
  out["reflected_packets"] = mdns_reflected_;
  return out;
}

Json LinuxLanServices::natpmp_status(const Json& config) const {
  Json arr = Json::array();
  for (const auto& l : natpmp_leases_) {
    Json o = Json::object();
    o["client_ip"] = l.client_ip;
    o["proto"] = l.proto;
    o["internal_port"] = static_cast<int64_t>(l.internal_port);
    o["external_port"] = static_cast<int64_t>(l.external_port);
    o["expires_at"] = l.expires_at;
    arr.push_back(std::move(o));
  }
  Json out = Json::object();
  out["enabled"] = config.get("natpmp").get("enabled").as_bool(false);
  out["active"] = (natpmp_fd_ >= 0);
  out["port"] = 5351;
  out["external_if"] = natpmp_ext_if_;
  out["active_leases"] = static_cast<int64_t>(natpmp_leases_.size());
  out["leases"] = std::move(arr);
  return out;
}

Json LinuxLanServices::bridge_info(const std::string& bridge_if) const {
  Json out = Json::object();
  out["bridge"] = bridge_if;
  Json fdb = Json::array();
#ifdef __linux__
  if (!bridge_if.empty()) {
    auto res = run_exec({"bridge", "fdb", "show", "br", bridge_if});
    std::istringstream iss(res.output);
    std::string line;
    while (std::getline(iss, line)) {
      if (!line.empty()) fdb.push_back(line);
    }
  }
#endif
  out["fdb"] = std::move(fdb);
  return out;
}

Json LinuxLanServices::bridge_attach_usb(const std::string& bridge_if,
                                         const std::string& usb_if,
                                         bool attach) {
  Json out = Json::object();
  out["bridge"] = bridge_if;
  out["interface"] = usb_if;
  out["attached"] = attach;
#ifdef __linux__
  if (attach) {
    auto r = run_exec({"ip", "link", "set", usb_if, "master", bridge_if});
    out["ok"] = (r.exit_code == 0);
    if (r.exit_code == 0) {
      attached_bridge_members_.emplace_back(bridge_if, usb_if);
    } else {
      out["error"] = r.output;
    }
  } else {
    auto r = run_exec({"ip", "link", "set", usb_if, "nomaster"});
    out["ok"] = (r.exit_code == 0);
  }
#else
  out["ok"] = true;
#endif
  return out;
}

}  // namespace airgate
