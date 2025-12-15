#include "daemon/linux_firewall.hpp"
#include "common/log.hpp"

#include <fstream>
#include <set>
#include <sstream>

namespace airgate {

namespace {
#ifdef __linux__
void ipt(const std::vector<std::string>& args) {
  std::vector<std::string> cmd = {"iptables", "-w", "2"};
  cmd.insert(cmd.end(), args.begin(), args.end());
  run_exec(cmd);
}

void ensure_chain_jump(const std::string& table,
                       const std::string& parent,
                       const std::string& chain) {
  ipt({"-t", table, "-N", chain});
  ipt({"-t", table, "-F", chain});
  // Ensure single jump at top of parent chain
  auto chk = run_exec({"iptables", "-w", "2", "-t", table, "-C", parent, "-j", chain});
  if (chk.exit_code != 0) {
    ipt({"-t", table, "-I", parent, "1", "-j", chain});
  }
}

void remove_chain_jump(const std::string& table,
                       const std::string& parent,
                       const std::string& chain) {
  ipt({"-t", table, "-D", parent, "-j", chain});
  ipt({"-t", table, "-F", chain});
  ipt({"-t", table, "-X", chain});
}
#endif
}  // namespace

bool LinuxFirewall::apply(const std::string& downstream_if,
                          const std::string& uplink_if,
                          const Json& config,
                          const std::vector<ClientInfo>& clients) {
  rollback();
  if (downstream_if.empty()) return true;

#ifdef __linux__
  // 1. Filter table: AIRGATE_FWD (block, AP isolation, allow forward) + AIRGATE_ACCT (zero-copy byte counters)
  ensure_chain_jump("filter", "FORWARD", "AIRGATE_FWD");
  ensure_chain_jump("filter", "FORWARD", "AIRGATE_ACCT");

  // Blocked client IPs
  for (const auto& ip : config.get("firewall").get("blocked_ips").as_array()) {
    if (ip.is_string() && !ip.as_string().empty()) {
      ipt({"-t", "filter", "-A", "AIRGATE_FWD", "-i", downstream_if,
           "-s", ip.as_string(), "-j", "DROP"});
      ipt({"-t", "filter", "-A", "AIRGATE_FWD", "-o", downstream_if,
           "-d", ip.as_string(), "-j", "DROP"});
    }
  }

  // AP client isolation (block lateral client-to-client forwarding on downstream_if)
  if (config.get("hotspot").get("ap_isolation").as_bool(false)) {
    ipt({"-t", "filter", "-A", "AIRGATE_FWD", "-i", downstream_if,
         "-o", downstream_if, "-j", "DROP"});
  }

  // Allow forwarding between downstream and all active uplinks (global + PBR)
  std::set<std::string> uplinks;
  if (!uplink_if.empty()) uplinks.insert(uplink_if);
  if (config.get("pbr").get("enabled").as_bool(false)) {
    for (const auto& r : config.get("pbr").get("rules").as_array()) {
      std::string u = r.get("uplink").as_string("");
      if (!u.empty()) uplinks.insert(u);
    }
  }
  for (const auto& u : uplinks) {
    ipt({"-t", "filter", "-A", "AIRGATE_FWD", "-i", downstream_if, "-o", u, "-j", "ACCEPT"});
    ipt({"-t", "filter", "-A", "AIRGATE_FWD", "-i", u, "-o", downstream_if,
         "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"});
  }

  // Zero-copy kernel accounting rules per connected client
  for (const auto& c : clients) {
    if (c.ip.empty()) continue;
    ipt({"-t", "filter", "-A", "AIRGATE_ACCT", "-i", downstream_if, "-s", c.ip});
    ipt({"-t", "filter", "-A", "AIRGATE_ACCT", "-o", downstream_if, "-d", c.ip});
  }

  // 2. NAT table: MASQUERADE + DNS Override + MITM Redirect + DNAT Port Forwards
  ensure_chain_jump("nat", "POSTROUTING", "AIRGATE_NAT");
  ensure_chain_jump("nat", "PREROUTING", "AIRGATE_PREROUTING");

  for (const auto& u : uplinks) {
    ipt({"-t", "nat", "-A", "AIRGATE_NAT", "-o", u, "-j", "MASQUERADE"});
  }

  // Local .lan DNS redirect (takes priority over generic dns_override when enabled)
  const Json& ldns = config.get("local_dns");
  const Json& dns = config.get("dns_override");
  if (ldns.get("enabled").as_bool(false)) {
    std::string port_s = std::to_string(ldns.get("listen_port").as_int(5354));
    ipt({"-t", "nat", "-A", "AIRGATE_PREROUTING", "-i", downstream_if,
         "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", port_s});
    ipt({"-t", "nat", "-A", "AIRGATE_PREROUTING", "-i", downstream_if,
         "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", port_s});
  } else if (dns.get("enabled").as_bool(false) && !dns.get("server").as_string("").empty()) {
    std::string dst = dns.get("server").as_string() + ":" +
                      std::to_string(dns.get("port").as_int(53));
    ipt({"-t", "nat", "-A", "AIRGATE_PREROUTING", "-i", downstream_if,
         "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", dst});
    ipt({"-t", "nat", "-A", "AIRGATE_PREROUTING", "-i", downstream_if,
         "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", dst});
  }

  // Transparent MITM redirects
  const Json& redir = config.get("redirect");
  if (redir.get("enabled").as_bool(false)) {
    for (const auto& r : redir.get("rules").as_array()) {
      std::string client_ip = r.get("client_ip").as_string("");
      std::string proto = r.get("proto").as_string("tcp");
      std::string target_host = r.get("target_host").as_string("");
      int target_port = static_cast<int>(r.get("target_port").as_int(0));
      if (target_host.empty() || target_port <= 0) continue;
      std::string dst = target_host + ":" + std::to_string(target_port);
      for (const auto& p : r.get("dst_ports").as_array()) {
        int port = static_cast<int>(p.as_int(0));
        if (port <= 0) continue;
        std::vector<std::string> args = {
            "-t", "nat", "-A", "AIRGATE_PREROUTING", "-i", downstream_if,
            "-p", proto, "--dport", std::to_string(port)
        };
        if (!client_ip.empty()) {
          args.push_back("-s");
          args.push_back(client_ip);
        }
        args.push_back("-j");
        args.push_back("DNAT");
        args.push_back("--to-destination");
        args.push_back(dst);
        ipt(args);
      }
    }
  }

  // Static DNAT port forwards
  for (const auto& fwd : config.get("port_forwards").as_array()) {
    std::string in_if = fwd.get("in_iface").as_string(uplink_if);
    std::string proto = fwd.get("proto").as_string("tcp");
    int listen_port = static_cast<int>(fwd.get("listen_port").as_int(0));
    std::string target_ip = fwd.get("target_ip").as_string("");
    int target_port = static_cast<int>(fwd.get("target_port").as_int(0));
    if (in_if.empty() || listen_port <= 0 || target_ip.empty() || target_port <= 0) continue;
    ipt({"-t", "nat", "-A", "AIRGATE_PREROUTING", "-i", in_if,
         "-p", proto, "--dport", std::to_string(listen_port),
         "-j", "DNAT", "--to-destination", target_ip + ":" + std::to_string(target_port)});
  }

  // 3. Mangle table: Carrier Hotspot TTL Fix & TCPMSS Clamping
  const Json& gw = config.get("gateway");
  int ttl_fix = static_cast<int>(gw.get("ttl_fix").as_int(0));
  bool mss_clamp = gw.get("tcp_mss_clamp").as_bool(true);
  if (ttl_fix > 0 || mss_clamp) {
    ensure_chain_jump("mangle", "FORWARD", "AIRGATE_MANGLE");
    if (mss_clamp) {
      ipt({"-t", "mangle", "-A", "AIRGATE_MANGLE", "-p", "tcp",
           "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"});
    }
    if (ttl_fix > 0) {
      ipt({"-t", "mangle", "-A", "AIRGATE_MANGLE", "-i", downstream_if,
           "-j", "TTL", "--ttl-set", std::to_string(ttl_fix)});
    }
  }

  dirty_ = true;
  return true;
#else
  (void)uplink_if;
  (void)config;
  (void)clients;
  return true;
#endif
}

void LinuxFirewall::rollback() {
  if (!dirty_) return;
#ifdef __linux__
  remove_chain_jump("filter", "FORWARD", "AIRGATE_FWD");
  remove_chain_jump("filter", "FORWARD", "AIRGATE_ACCT");
  remove_chain_jump("nat", "POSTROUTING", "AIRGATE_NAT");
  remove_chain_jump("nat", "PREROUTING", "AIRGATE_PREROUTING");
  remove_chain_jump("mangle", "FORWARD", "AIRGATE_MANGLE");
#endif
  dirty_ = false;
}

std::map<std::string, std::pair<uint64_t, uint64_t>>
LinuxFirewall::read_client_counters() const {
  std::map<std::string, std::pair<uint64_t, uint64_t>> out;
#ifdef __linux__
  if (!dirty_) return out;
  auto res = run_exec({"iptables", "-w", "2", "-t", "filter", "-L", "AIRGATE_ACCT", "-v", "-n", "-x"});
  if (res.exit_code != 0) return out;
  std::istringstream iss(res.output);
  std::string line;
  while (std::getline(iss, line)) {
    std::istringstream ls(line);
    uint64_t pkts = 0, bytes = 0;
    std::string prot, opt, in_if, out_if, src, dst;
    if (!(ls >> pkts >> bytes >> prot >> opt >> in_if >> out_if >> src >> dst)) continue;
    if (src != "0.0.0.0/0") {
      out[src].second += bytes;  // client tx (upload)
    } else if (dst != "0.0.0.0/0") {
      out[dst].first += bytes;   // client rx (download)
    }
  }
#endif
  return out;
}

std::vector<ConntrackEntry> LinuxFirewall::read_conntrack(
    const std::string& filter_ip,
    const std::string& filter_proto,
    int limit) const {
  std::vector<ConntrackEntry> out;
#ifdef __linux__
  std::ifstream f("/proc/net/nf_conntrack");
  if (!f.is_open()) return out;
  std::string line;
  while (std::getline(f, line) && static_cast<int>(out.size()) < limit) {
    std::istringstream iss(line);
    std::string family, fam_num, proto, proto_num, ttl;
    if (!(iss >> family >> fam_num >> proto >> proto_num >> ttl)) continue;
    if (!filter_proto.empty() && proto != filter_proto) continue;

    ConntrackEntry e;
    e.proto = proto;
    std::string tok;
    bool seen_first_src = false;
    bool seen_first_bytes = false;
    while (iss >> tok) {
      if (tok.rfind("src=", 0) == 0) {
        if (!seen_first_src) { e.src_ip = tok.substr(4); seen_first_src = true; }
        else if (e.reply_src_ip.empty()) { e.reply_src_ip = tok.substr(4); }
      } else if (tok.rfind("dst=", 0) == 0 && e.dst_ip.empty()) {
        e.dst_ip = tok.substr(4);
      } else if (tok.rfind("sport=", 0) == 0) {
        if (e.src_port == 0) e.src_port = std::atoi(tok.substr(6).c_str());
        else if (e.reply_src_port == 0) e.reply_src_port = std::atoi(tok.substr(6).c_str());
      } else if (tok.rfind("dport=", 0) == 0 && e.dst_port == 0) {
        e.dst_port = std::atoi(tok.substr(6).c_str());
      } else if (tok.rfind("bytes=", 0) == 0) {
        uint64_t b = std::strtoull(tok.substr(6).c_str(), nullptr, 10);
        if (!seen_first_bytes) { e.orig_bytes = b; seen_first_bytes = true; }
        else { e.reply_bytes = b; }
      } else if (tok == "ESTABLISHED" || tok == "SYN_SENT" || tok == "TIME_WAIT" ||
                 tok == "CLOSE_WAIT" || tok == "FIN_WAIT") {
        e.state = tok;
      }
    }
    if (!filter_ip.empty() && e.src_ip != filter_ip && e.dst_ip != filter_ip) continue;
    out.push_back(std::move(e));
  }
#else
  (void)filter_ip;
  (void)filter_proto;
  (void)limit;
#endif
  return out;
}

}  // namespace airgate
