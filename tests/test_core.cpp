#include "common/config.hpp"
#include "common/ipv4_classifier.hpp"
#include "common/json.hpp"
#include "daemon/event_loop.hpp"
#include "daemon/gateway_controller.hpp"
#include "daemon/linux_capture.hpp"
#include "daemon/linux_diagnostics.hpp"
#include "daemon/linux_lan_services.hpp"
#include "daemon/rpc_server.hpp"
#include "daemon/topology_builder.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>
#include <vector>

using namespace airgate;

#define CHECK(cond)                                                          \
  do {                                                                       \
    if (!(cond)) {                                                           \
      std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, \
                   #cond);                                                   \
      std::exit(1);                                                          \
    }                                                                        \
  } while (0)

static void test_json() {
  Json obj = Json::object();
  obj["enabled"] = true;
  obj["count"] = 42;
  obj["name"] = "airgate\n\"test\"";
  Json arr = Json::array();
  arr.push_back(1);
  arr.push_back("two");
  obj["items"] = arr;

  Json parsed;
  std::string err;
  CHECK(Json::parse(obj.dump(), parsed, &err));
  CHECK(parsed.get("enabled").as_bool() == true);
  CHECK(parsed.get("count").as_int() == 42);
  CHECK(parsed.get("name").as_string() == "airgate\n\"test\"");
  CHECK(parsed.get("items").as_array().size() == 2);
  std::printf("[PASS] test_json\n");
}

static void test_ipv4_classifier() {
  CHECK(classify_ipv4("198.18.0.1").kind == "Fake-IP");
  CHECK(classify_ipv4("100.64.1.5").kind == "CGNAT");
  CHECK(classify_ipv4("169.254.10.2").kind == "Link-Local");
  CHECK(classify_ipv4("192.168.43.1").kind == "Private");
  CHECK(classify_ipv4("8.8.8.8").is_public == true);
  CHECK(classify_ipv4("not-an-ip").kind == "Invalid");
  std::printf("[PASS] test_ipv4_classifier\n");
}

static void test_config_atomic() {
  std::string path = "/tmp/airgate_test_config.json";
  ::unlink(path.c_str());

  ConfigStore store(path);
  CHECK(store.data().get("enabled").as_bool() == false);

  Json patch = Json::object();
  patch["enabled"] = true;
  Json gw = Json::object();
  gw["tcp_cc"] = "bbr";
  gw["ttl_fix"] = 65;
  patch["gateway"] = gw;

  std::string err;
  CHECK(store.apply_patch(patch, &err));

  ConfigStore reloaded(path);
  CHECK(reloaded.load());
  CHECK(reloaded.data().get("enabled").as_bool() == true);
  CHECK(reloaded.data().get("gateway").get("tcp_cc").as_string() == "bbr");
  CHECK(reloaded.data().get("gateway").get("ttl_fix").as_int() == 65);
  CHECK(reloaded.data().get("local_dns").get("domain").as_string() == "lan");

  ::unlink(path.c_str());
  std::printf("[PASS] test_config_atomic\n");
}

static void test_dns_and_local_dns_packets() {
  // Craft IPv4 + UDP:53 + DNS query for "nas.lan" (type A)
  std::vector<uint8_t> pkt = {
      // IPv4 header (20 bytes): src 192.168.43.10 -> dst 192.168.43.1, proto 17 (UDP)
      0x45, 0x00, 0x00, 0x35, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00,
      192, 168, 43, 10, 192, 168, 43, 1,
      // UDP header (8 bytes): sport 54321 -> dport 53
      0xD4, 0x31, 0x00, 0x35, 0x00, 0x21, 0x00, 0x00,
      // DNS header (12 bytes): id=0x1234, standard query, qdcount=1
      0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      // QNAME: 3 "nas" 3 "lan" 0, QTYPE=A(1), QCLASS=IN(1)
      3, 'n', 'a', 's', 3, 'l', 'a', 'n', 0, 0x00, 0x01, 0x00, 0x01
  };
  DnsSnoopEntry dns_entry;
  CHECK(parse_dns_query_packet(pkt.data(), pkt.size(), false, dns_entry));
  CHECK(dns_entry.client_ip == "192.168.43.10");
  CHECK(dns_entry.qname == "nas.lan");
  CHECK(dns_entry.qtype == 1);

  std::vector<uint8_t> resp;
  CHECK(build_local_dns_a_response(pkt.data() + 28, pkt.size() - 28, "192.168.43.99", resp));
  CHECK(resp.size() == (pkt.size() - 28) + 16);
  CHECK(resp[resp.size() - 4] == 192 && resp[resp.size() - 1] == 99);
  std::printf("[PASS] test_dns_and_local_dns_packets\n");
}

static void test_tls_sni_parser() {
  // Build minimal IPv4 + TCP + TLS 1.3 ClientHello with SNI "api.example.com"
  std::string host = "api.example.com";
  std::vector<uint8_t> ext;
  // SNI extension (0x0000)
  uint16_t sni_list_len = static_cast<uint16_t>(3 + host.size());
  uint16_t sni_ext_len = static_cast<uint16_t>(2 + sni_list_len);
  ext.push_back(0x00); ext.push_back(0x00);
  ext.push_back(sni_ext_len >> 8); ext.push_back(sni_ext_len & 0xFF);
  ext.push_back(sni_list_len >> 8); ext.push_back(sni_list_len & 0xFF);
  ext.push_back(0x00);  // host_name
  ext.push_back(static_cast<uint8_t>(host.size() >> 8));
  ext.push_back(static_cast<uint8_t>(host.size() & 0xFF));
  ext.insert(ext.end(), host.begin(), host.end());
  // supported_versions extension (0x002b) with TLS 1.3 (0x0304)
  ext.insert(ext.end(), {0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04});

  std::vector<uint8_t> body;
  body.push_back(0x03); body.push_back(0x03);  // legacy TLS 1.2
  body.insert(body.end(), 32, 0xAA);           // random
  body.push_back(0x00);                        // session id len = 0
  body.insert(body.end(), {0x00, 0x02, 0x13, 0x01});  // cipher suites
  body.insert(body.end(), {0x01, 0x00});              // compression
  body.push_back(static_cast<uint8_t>(ext.size() >> 8));
  body.push_back(static_cast<uint8_t>(ext.size() & 0xFF));
  body.insert(body.end(), ext.begin(), ext.end());

  std::vector<uint8_t> pkt = {
      // IPv4 header (20 bytes): proto 6 (TCP)
      0x45, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00,
      192, 168, 43, 10, 93, 184, 216, 34,
      // TCP header (20 bytes): dport 443, data offset 5 (20 bytes)
      0xC0, 0x01, 0x01, 0xBB, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xFF, 0xFF, 0, 0, 0, 0,
      // TLS record header (5 bytes) + Handshake header (4 bytes)
      0x16, 0x03, 0x01, 0x00, static_cast<uint8_t>(body.size() + 4),
      0x01, 0x00, 0x00, static_cast<uint8_t>(body.size())
  };
  pkt.insert(pkt.end(), body.begin(), body.end());

  TlsSnoopEntry entry;
  CHECK(parse_tls_sni_packet(pkt.data(), pkt.size(), false, entry));
  CHECK(entry.sni == "api.example.com");
  CHECK(entry.dst_port == 443);
  CHECK(entry.tls_version == "TLS 1.3");
  std::printf("[PASS] test_tls_sni_parser\n");
}

static void test_stun_and_port_spec() {
  auto ports = parse_port_spec("22,80,8000-8003");
  CHECK(ports.size() == 6);
  CHECK(ports[0] == 22 && ports[2] == 8000 && ports[5] == 8003);

  uint8_t req[20], txid[12];
  build_stun_binding_request(req, txid);
  // Build matching STUN Binding Success Response with XOR-MAPPED-ADDRESS 1.2.3.4:54321
  uint8_t resp[32] = {};
  resp[0] = 0x01; resp[1] = 0x01; resp[3] = 12;
  resp[4] = 0x21; resp[5] = 0x12; resp[6] = 0xA4; resp[7] = 0x42;
  std::memcpy(resp + 8, txid, 12);
  resp[20] = 0x00; resp[21] = 0x20; resp[22] = 0x00; resp[23] = 0x08;
  resp[25] = 0x01;  // IPv4
  uint16_t xport = static_cast<uint16_t>(54321u ^ 0x2112u);
  resp[26] = static_cast<uint8_t>(xport >> 8);
  resp[27] = static_cast<uint8_t>(xport & 0xFF);
  resp[28] = static_cast<uint8_t>(1 ^ 0x21);
  resp[29] = static_cast<uint8_t>(2 ^ 0x12);
  resp[30] = static_cast<uint8_t>(3 ^ 0xA4);
  resp[31] = static_cast<uint8_t>(4 ^ 0x42);

  std::string mip;
  uint16_t mport = 0;
  CHECK(parse_stun_xor_mapped_address(resp, sizeof(resp), txid, mip, mport));
  CHECK(mip == "1.2.3.4" && mport == 54321);
  std::printf("[PASS] test_stun_and_port_spec\n");
}

static void test_controller_full_rpc() {
  std::string cfg_path = "/tmp/airgate_test_ctrl_cfg.json";
  ::unlink(cfg_path.c_str());

  EventLoop loop;
  ConfigStore cfg(cfg_path);
  RpcServer rpc(loop, "/tmp/airgate_unused.sock");
  GatewayController ctrl(loop, cfg, rpc, "/tmp/airgate_test_caps");
  ctrl.start();

  auto ping = ctrl.handle_rpc("system.ping", Json::object(), -1);
  CHECK(ping.ok && ping.result.get("version").as_string() == "0.2.0-android");

  Json host_p = Json::object();
  host_p["host"] = "nas";
  host_p["ip"] = "192.168.43.50";
  auto hres = ctrl.handle_rpc("local_dns.host_set", host_p, -1);
  CHECK(hres.ok && hres.result.get("hosts").get("nas").as_string() == "192.168.43.50");

  auto mres = ctrl.handle_rpc("mdns.status", Json::object(), -1);
  CHECK(mres.ok && mres.result.get("enabled").as_bool() == false);

  auto nres = ctrl.handle_rpc("natpmp.status", Json::object(), -1);
  CHECK(nres.ok && nres.result.get("port").as_int() == 5351);

  auto p2p = ctrl.handle_rpc("hotspot.p2p_repeater", Json::object(), -1);
  CHECK(p2p.ok && p2p.result.get("mode").as_string() == "wifi_direct_p2p_go");

  auto reset_res = ctrl.handle_rpc("system.reset", Json::object(), -1);
  CHECK(reset_res.ok && reset_res.result.get("enabled").as_bool() == false);

  ::unlink(cfg_path.c_str());
  std::printf("[PASS] test_controller_full_rpc (host RSS = %lld KB)\n",
              static_cast<long long>(ping.result.get("rss_kb").as_int()));
}

int main() {
  test_json();
  test_ipv4_classifier();
  test_config_atomic();
  test_dns_and_local_dns_packets();
  test_tls_sni_parser();
  test_stun_and_port_spec();
  test_controller_full_rpc();
  std::printf("All AirGate Android full-suite tests passed.\n");
  return 0;
}
