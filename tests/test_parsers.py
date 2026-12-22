"""Parser tests against sanitized pfSense fixtures."""

from __future__ import annotations

from pfsense_mcp import parsers


def test_parse_rules_extracts_action_iface_and_counters(fixture_text):
    rules = parsers.parse_rules(fixture_text("pfctl_sr_vv.txt"))
    assert len(rules) == 6
    assert {r.action for r in rules} >= {"scrub", "block", "pass"}
    openvpn_rule = next(r for r in rules if r.port == "1194")
    assert openvpn_rule.interface == "igb0"
    assert openvpn_rule.states == 4
    assert openvpn_rule.packets == 15420

    unused_rule = next(r for r in rules if r.port == "443")
    assert unused_rule.packets == 0
    assert unused_rule.states == 0
    assert unused_rule.evaluations == 19300


def test_parse_nat_extracts_kinds_and_targets(fixture_text):
    entries = parsers.parse_nat(fixture_text("pfctl_sn.txt"))
    assert len(entries) >= 5
    nat_entries = [e for e in entries if e.kind == "nat"]
    rdr_entries = [e for e in entries if e.kind == "rdr"]
    assert len(nat_entries) == 2
    assert len(rdr_entries) == 2
    assert rdr_entries[0].internal == "192.168.10.50 port 443"


def test_parse_interfaces_extracts_ip_mac_status_and_loopback(fixture_text):
    ifaces = parsers.parse_interfaces(fixture_text("ifconfig.txt"))
    by_name = {i.name: i for i in ifaces}
    assert by_name["igb0"].status == "active"
    assert "198.51.100.10" in by_name["igb0"].ipv4
    assert by_name["igb0"].mac == "02:00:00:aa:bb:01"
    assert by_name["igb2"].status == "no carrier"
    assert "127.0.0.1" in by_name["lo0"].ipv4


def test_parse_log_lines_extracts_syslog_fields(fixture_text):
    lines = parsers.parse_log_lines(fixture_text("system.log.txt"))
    assert len(lines) == 5
    ssh_line = next((line for line in lines if line.program and "sshd" in line.program), None)
    assert ssh_line is not None
    assert ssh_line.host == "fw-acme.example.local"
    assert ssh_line.timestamp == "Dec 21 08:01:12"


def test_parse_log_lines_respects_limit(fixture_text):
    lines = parsers.parse_log_lines(fixture_text("system.log.txt"), limit=2)
    assert len(lines) == 2


def test_parse_alias_names_and_table(fixture_text):
    names = parsers.parse_alias_names(fixture_text("pfctl_sT.txt"))
    assert "TrustedAdmins" in names
    alias = parsers.parse_alias_table("BlockedIPs", "198.51.100.5\n203.0.113.0/24\n")
    assert alias.members == ["198.51.100.5", "203.0.113.0/24"]


def test_parse_states_basic_and_garbage():
    text = (
        "igb0 tcp 192.168.10.50:443 <- 203.0.113.42:54321       ESTABLISHED:ESTABLISHED\n"
        "all udp 192.168.10.1:53 -> 198.51.100.53:53           SINGLE:NO_TRAFFIC\n"
        "unparseable noise line\n"
    )
    states = parsers.parse_states(text)
    assert len(states) == 3
    assert states[0].interface == "igb0"
    assert states[0].direction == "<-"
    assert states[0].src == "192.168.10.50:443"
    assert states[0].dst == "203.0.113.42:54321"
    assert states[2].raw == "unparseable noise line"


def test_parse_config_aliases_includes_port_alias():
    xml = """<?xml version="1.0"?>
    <pfsense>
      <aliases>
        <alias>
          <name>Web_Ports</name>
          <type>port</type>
          <address>80 443</address>
          <descr>HTTP and HTTPS</descr>
        </alias>
        <alias>
          <name>AD_Server</name>
          <type>host</type>
          <address>192.168.10.10</address>
        </alias>
      </aliases>
    </pfsense>
    """
    by_name = {a.name: a for a in parsers.parse_config_aliases(xml)}
    assert by_name["Web_Ports"].type == "port"
    assert by_name["Web_Ports"].address == ["80", "443"]
    assert by_name["AD_Server"].address == ["192.168.10.10"]


def test_parse_config_aliases_empty_on_garbage():
    assert parsers.parse_config_aliases("<<<not xml") == []


def test_parse_services_detects_running_and_stopped():
    ps_out = (
        "  PID STAT    TIME COMMAND\n"
        "  412 Ss   0:12.10 /usr/local/sbin/unbound -c /var/unbound/unbound.conf\n"
        "  801 Ss   0:04.22 /usr/local/bin/dpinger -S -r 0 -i WAN_DHCP\n"
    )
    services = {s.name: s for s in parsers.parse_services(ps_out)}
    assert services["unbound"].running is True
    assert services["dpinger"].running is True
    assert services["snort"].running is False
    # Ensure no duplicate service entries (e.g. dpinger)
    names = [s.name for s in parsers.parse_services(ps_out)]
    assert len(names) == len(set(names))


def test_parse_dhcp_leases_and_filter():
    raw = """
lease 192.168.10.101 {
  starts 1 2026/12/21 08:00:00;
  ends 1 2026/12/21 16:00:00;
  binding state active;
  hardware ethernet 02:00:00:11:22:33;
  client-hostname "workstation-01";
}
lease 192.168.10.102 {
  starts 1 2026/12/21 09:00:00;
  ends 1 2026/12/21 17:00:00;
  binding state active;
  hardware ethernet 02:00:00:44:55:66;
  client-hostname "printer-02";
}
"""
    all_leases = parsers.parse_dhcp_leases(raw)
    assert len(all_leases) == 2
    filtered = parsers.parse_dhcp_leases(raw, filter_text="printer")
    assert len(filtered) == 1
    assert filtered[0].ip == "192.168.10.102"
    assert filtered[0].mac == "02:00:00:44:55:66"


def test_parse_arp():
    raw = (
        "? (192.168.10.101) at 02:00:00:11:22:33 on igb1 expires in 1180 seconds [ethernet]\n"
        "? (192.168.10.200) at (incomplete) on igb1 expired [ethernet]\n"
    )
    entries = parsers.parse_arp(raw)
    assert len(entries) == 2
    assert entries[0].ip == "192.168.10.101"
    assert entries[1].mac == "(incomplete)"


def test_parse_listening_ports():
    raw = (
        "USER     COMMAND    PID   FD PROTO  LOCAL ADDRESS         FOREIGN ADDRESS\n"
        "root     sshd       4120  4  tcp4   *:22                  *:*\n"
        "unbound  unbound    412   5  udp4   192.168.10.1:53       *:*\n"
    )
    ports = parsers.parse_listening_ports(raw)
    assert len(ports) == 2
    assert ports[0].command == "sshd"
    assert ports[1].local_address == "192.168.10.1:53"


def test_parse_vpn_status():
    raw = (
        "TITLE,OpenVPN 2.6\n"
        "HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,"
        "Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username\n"
        "CLIENT_LIST,alice,203.0.113.55:51234,10.10.20.6,,102400,204800,"
        "2026-12-21 08:00:00,1797840000,alice\n"
    )
    clients = parsers.parse_vpn_status(raw)
    assert len(clients) == 1
    assert clients[0].common_name == "alice"
    assert clients[0].virtual_address == "10.10.20.6"
    assert clients[0].username == "alice"


def test_parse_ipsec_sas():
    raw = """con1000: #4, ESTABLISHED, IKEv2, a1b2c3d4_i e5f60718_r*
  local  '198.51.100.10' @ 198.51.100.10[4500]
  remote '203.0.113.20' @ 203.0.113.20[4500]
  AES_GCM_16-256/PRF_HMAC_SHA2_256/MODP_2048
  established 3612s ago, rekeying in 24100s
  con1000: #12, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256
    installed 1200s ago, rekeying in 1800s
    in  c0ffee01,  482100 bytes,   1024 packets,     2s ago
    out c0ffee02,  912400 bytes,   2048 packets,     1s ago
    local  192.168.10.0/24
    remote 10.20.0.0/24
"""
    sas = parsers.parse_ipsec_sas(raw)
    assert len(sas) == 1
    assert sas[0].name == "con1000"
    assert sas[0].state == "ESTABLISHED"
    assert sas[0].ike_version == "IKEv2"
    assert len(sas[0].children) == 1
    child = sas[0].children[0]
    assert child.state == "INSTALLED"
    assert child.bytes_in == 482100
    assert child.packets_out == 2048
    assert child.local_ts == ["192.168.10.0/24"]
    assert child.remote_ts == ["10.20.0.0/24"]


def test_parse_wireguard_status():
    raw = """interface: tun_wg0
  public key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
  listening port: 51820

peer: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
  endpoint: 203.0.113.77:51820
  allowed ips: 10.50.0.2/32, 192.168.99.0/24
  latest handshake: 42 seconds ago
  transfer: 14.20 MiB received, 8.15 MiB sent
  persistent keepalive: every 25 seconds
"""
    ifaces = parsers.parse_wireguard_status(raw)
    assert len(ifaces) == 1
    assert ifaces[0].name == "tun_wg0"
    assert ifaces[0].listening_port == 51820
    assert len(ifaces[0].peers) == 1
    peer = ifaces[0].peers[0]
    assert peer.endpoint == "203.0.113.77:51820"
    assert peer.allowed_ips == ["10.50.0.2/32", "192.168.99.0/24"]
    assert peer.transfer_rx == "14.20 MiB"
    assert peer.transfer_tx == "8.15 MiB"


def test_parse_carp_vips():
    raw = """igb0: flags=1008843<UP,BROADCAST,RUNNING> metric 0 mtu 1500
	inet 198.51.100.10 netmask 0xffffff00 broadcast 198.51.100.255
	inet 198.51.100.12 netmask 0xffffff00 broadcast 198.51.100.255 vhid 1
	carp: MASTER vhid 1 advbase 1 advskew 0
igb1: flags=1008843<UP,BROADCAST,RUNNING> metric 0 mtu 1500
	inet 192.168.10.2 netmask 0xffffff00 broadcast 192.168.10.255
	inet 192.168.10.1 netmask 0xffffff00 broadcast 192.168.10.255 vhid 2
	carp: BACKUP vhid 2 advbase 1 advskew 100
"""
    vips = parsers.parse_carp_vips(raw)
    assert len(vips) == 2
    assert vips[0].interface == "igb0"
    assert vips[0].state == "MASTER"
    assert vips[0].vhid == 1
    assert vips[0].vip == "198.51.100.12"
    assert vips[1].state == "BACKUP"
    assert vips[1].advskew == 100
    assert vips[1].vip == "192.168.10.1"
