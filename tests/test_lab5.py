from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP

from viruswall.network import ConnectionInfo, NetworkAnalyzer, NetworkRules, parse_packet


def test_connection_rules():
    rules = NetworkRules(max_connections=2, max_distinct_ips=2, max_repeats=2,
                         suspicious_ips=("203.0.113.10",))
    analyzer = NetworkAnalyzer(rules, clock=lambda: 100.0)
    first = ConnectionInfo("tcp", "127.0.0.1", 5000, "203.0.113.10", 443, "ESTABLISHED", 1, "unknown", "now")
    second = ConnectionInfo("tcp", "127.0.0.1", 5001, "198.51.100.20", 443, "ESTABLISHED", 1, "unknown", "now")
    assert any(f.rule == "suspicious_ip" for f in analyzer.analyze_connection(first))
    assert {f.rule for f in analyzer.analyze_connection(second)} >= {"connection_burst", "many_destinations"}


def test_packet_dns_and_rules():
    packet = IP(src="127.0.0.1", dst="8.8.8.8") / UDP(sport=1111, dport=53) / DNS(rd=1, qd=DNSQR(qname="bad.example"))
    info = parse_packet(packet)
    assert info.dns_query == "bad.example" and info.protocol == "udp"
    analyzer = NetworkAnalyzer(NetworkRules(max_dns_queries=1, suspicious_dns_suffixes=("example",)))
    assert {f.rule for f in analyzer.analyze_packet(info)} == {"suspicious_dns", "dns_burst"}
    analyzer.analyze_packet(info)
    assert analyzer.flows()[0]["packets"] == 2
    assert analyzer.flows()[0]["bytes"] == 2 * info.length


def test_non_ip_packet_ignored():
    from scapy.layers.l2 import Ether
    assert parse_packet(Ether()) is None


def _fake_connection(local, remote, status="ESTABLISHED", pid=None):
    import socket
    from types import SimpleNamespace
    return SimpleNamespace(laddr=SimpleNamespace(ip=local[0], port=local[1]),
                           raddr=SimpleNamespace(ip=remote[0], port=remote[1]) if remote else (),
                           type=socket.SOCK_STREAM, status=status, pid=pid)


def test_connections_fallback_to_accessible_processes(monkeypatch):
    import psutil
    from viruswall import network

    def denied(kind="inet"):
        raise psutil.AccessDenied(pid=None)

    class FakeProcess:
        pid = 321

        def net_connections(self, kind="inet"):
            return [_fake_connection(("127.0.0.1", 5000), ("203.0.113.9", 443))]

    monkeypatch.setattr(psutil, "net_connections", denied)
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: [FakeProcess()])
    monkeypatch.setattr(network, "_proc_net_connections", lambda: [])
    result = network.scan_connections()
    assert result.degraded is True and "процессы" in result.message
    assert len(result.connections) == 1
    connection = result.connections[0]
    assert (connection.pid, connection.remote_ip, connection.direction) == (321, "203.0.113.9", "outbound_inferred")


def test_proc_address_parsing():
    from viruswall.network import _proc_address
    import socket
    assert _proc_address("0100007F:1F90", socket.AF_INET) == ("127.0.0.1", 8080)
    assert _proc_address("00000000000000000000000001000000:1F90", socket.AF_INET6) == ("::1", 8080)


def test_capture_error_mentions_privileges(monkeypatch):
    import scapy.sendrecv
    from viruswall import network

    def denied(*args, **kwargs):
        raise PermissionError("raw socket denied")

    monkeypatch.setattr(scapy.sendrecv, "sniff", denied)
    monkeypatch.setattr(network, "capture_privilege_hint", lambda: "нужен root или CAP_NET_RAW")
    try:
        network.capture_packets("lo", count=1, timeout=1.0)
    except PermissionError as exc:
        assert "root" in str(exc) and "CAP_NET_RAW" in str(exc)
    else:
        raise AssertionError("capture denial accepted")
