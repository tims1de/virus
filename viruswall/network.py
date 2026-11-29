"""Пассивный мониторинг соединений и пакетов локальной станции."""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
import ipaddress
import os
import socket
import time

from .models import Finding, now_utc
from .network_indicators import NetworkIndicators


@dataclass(frozen=True)
class ConnectionInfo:
    protocol: str
    local_ip: str
    local_port: int
    remote_ip: str | None
    remote_port: int | None
    state: str
    pid: int | None
    direction: str
    observed_at: str

    def to_dict(self):
        return asdict(self)


@dataclass(frozen=True)
class PacketInfo:
    source_ip: str
    destination_ip: str
    protocol: str
    source_port: int | None
    destination_port: int | None
    dns_query: str | None
    observed_at: str
    length: int = 0

    def to_dict(self):
        return asdict(self)


def list_interfaces() -> dict[str, list[str]]:
    """Вернуть интерфейсы и их IPv4/IPv6 адреса."""
    import psutil
    result = {}
    for name, addresses in psutil.net_if_addrs().items():
        result[name] = [item.address for item in addresses if item.family in (socket.AF_INET, socket.AF_INET6)]
    return result


@dataclass(frozen=True)
class ConnectionScan:
    """Результат опроса соединений с признаком ограниченного доступа."""

    connections: list[ConnectionInfo]
    degraded: bool = False
    message: str = ""


_TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
    "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
    "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING", "0C": "NEW_SYN_RECV",
}


def _infer_direction(proto: str, status: str, local: tuple[str, int],
                     remote: tuple[str, int] | None, listeners: set[tuple[str, int]]) -> str:
    if status == "LISTEN":
        return "listening"
    # Направление established TCP выводится по локальному слушающему порту.
    if proto == "tcp" and remote and status == "ESTABLISHED":
        return ("inbound_inferred"
                if (local[0], local[1]) in listeners
                or ("0.0.0.0", local[1]) in listeners
                or ("::", local[1]) in listeners
                else "outbound_inferred")
    return "unknown"


def _connection_from_psutil(item, listeners: set[tuple[str, int]],
                            pid_override: int | None = None) -> ConnectionInfo | None:
    local = item.laddr
    if not local:
        return None
    remote = item.raddr
    local_pair = (local.ip, local.port)
    remote_pair = (remote.ip, remote.port) if remote else None
    proto = "tcp" if item.type == socket.SOCK_STREAM else "udp"
    status = item.status or "NONE"
    return ConnectionInfo(proto, local_pair[0], local_pair[1],
                          remote_pair[0] if remote_pair else None,
                          remote_pair[1] if remote_pair else None,
                          status, item.pid if pid_override is None else pid_override,
                          _infer_direction(proto, status, local_pair, remote_pair, listeners),
                          now_utc())


def _connections_from_psutil(pairs) -> list[ConnectionInfo]:
    pairs = list(pairs)
    listeners = {(item.laddr.ip, item.laddr.port) for item, _ in pairs
                 if item.type == socket.SOCK_STREAM and item.status == "LISTEN" and item.laddr}
    found = []
    for item, pid_override in pairs:
        info = _connection_from_psutil(item, listeners, pid_override)
        if info is not None:
            found.append(info)
    return found


def _dedupe(connections: list[ConnectionInfo]) -> list[ConnectionInfo]:
    seen = set()
    unique = []
    for item in connections:
        key = (item.protocol, item.local_ip, item.local_port, item.remote_ip,
               item.remote_port, item.pid, item.state)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def _proc_address(value: str, family: int) -> tuple[str, int] | None:
    try:
        raw, port_hex = value.split(":")
        raw_bytes = bytes.fromhex(raw)
        port = int(port_hex, 16)
        if family == socket.AF_INET:
            ip = socket.inet_ntoa(raw_bytes[::-1])
        else:
            ip = socket.inet_ntop(socket.AF_INET6,
                                  b"".join(raw_bytes[index:index + 4][::-1]
                                           for index in range(0, 16, 4)))
        return ip, port
    except (ValueError, OSError):
        return None


def _proc_net_connections() -> list[ConnectionInfo]:
    """Резервный разбор /proc/net на Linux: соединения видны без root, PID может отсутствовать."""
    if not os.path.isdir("/proc/net"):
        return []
    entries: list[tuple[str, str, tuple[str, int], tuple[str, int] | None]] = []
    sources = (("tcp", socket.AF_INET, True), ("tcp6", socket.AF_INET6, True),
               ("udp", socket.AF_INET, False), ("udp6", socket.AF_INET6, False))
    for name, family, is_tcp in sources:
        try:
            with open(f"/proc/net/{name}", encoding="ascii", errors="replace") as stream:
                next(stream, None)
                for line in stream:
                    fields = line.split()
                    if len(fields) < 4:
                        continue
                    local = _proc_address(fields[1], family)
                    if local is None:
                        continue
                    remote = _proc_address(fields[2], family)
                    if remote is not None and remote[1] == 0:
                        remote = None
                    state = _TCP_STATES.get(fields[3].upper(), fields[3].upper()) if is_tcp else "NONE"
                    entries.append(("tcp" if is_tcp else "udp", state, local, remote))
        except OSError:
            continue
    listeners = {local for proto, state, local, _ in entries
                 if proto == "tcp" and state == "LISTEN"}
    return [ConnectionInfo(proto, local[0], local[1],
                           remote[0] if remote else None,
                           remote[1] if remote else None,
                           state, None,
                           _infer_direction(proto, state, local, remote, listeners),
                           now_utc())
            for proto, state, local, remote in entries]


def _connections_from_processes() -> list[ConnectionInfo]:
    """Собрать соединения доступных процессов, если глобальный список запрещён ОС."""
    import psutil
    pairs = []
    for process in psutil.process_iter(["pid"]):
        try:
            getter = getattr(process, "net_connections", None) or process.connections
            items = getter(kind="inet")
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
        pairs.extend((item, process.pid) for item in items)
    return _connections_from_psutil(pairs)


def scan_connections() -> ConnectionScan:
    """Опрос соединений: psutil, затем /proc/net и доступные процессы без root."""
    try:
        import psutil
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("Для мониторинга сети установите psutil") from exc
    try:
        connections = psutil.net_connections(kind="inet")
        return ConnectionScan(_dedupe(_connections_from_psutil((item, None) for item in connections)))
    except (psutil.AccessDenied, PermissionError) as exc:
        fallback_error = exc
    for loader, message in (
        (_proc_net_connections,
         "ОС ограничила глобальный список соединений: показаны сокеты из /proc/net; PID недоступен без root"),
        (_connections_from_processes,
         "ОС ограничила глобальный список соединений: показаны только доступные процессы; для полного списка нужен root"),
    ):
        try:
            found = _dedupe(loader())
        except (OSError, RuntimeError):
            found = []
        if found:
            return ConnectionScan(found, True, message)
    raise PermissionError("ОС запретила просмотр сетевых соединений; для полного списка нужен root") from fallback_error


def list_connections() -> list[ConnectionInfo]:
    """Список доступных ОС соединений; направление не всегда определимо."""
    result = scan_connections()
    return result.connections


def capture_privilege_hint() -> str:
    """Короткая подсказка о правах, необходимых для захвата пакетов."""
    if os.name == "nt":
        try:
            import ctypes
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            is_admin = False
        return "" if is_admin else ("Для захвата пакетов в Windows нужны права администратора "
                                    "и установленный Npcap.")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return ""
    platform = os.uname().sysname if hasattr(os, "uname") else ""
    if platform == "Linux":
        return ("Для захвата пакетов нужны права root или capability CAP_NET_RAW; "
                "список соединений при этом остаётся доступным. Запустите приложение через sudo "
                "или выдайте право захвата Python: sudo setcap cap_net_raw,cap_net_admin+eip <python>.")
    return ("Для захвата пакетов нужны повышенные права (root или права BPF); "
            "список соединений при этом остаётся доступным. Запустите приложение через sudo.")


def parse_packet(packet) -> PacketInfo | None:
    """Извлечь только метаданные IP/TCP/UDP/DNS, не сохраняя полезную нагрузку."""
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.dns import DNS, DNSQR
    ip = packet.getlayer(IP) or packet.getlayer(IPv6)
    if ip is None:
        return None
    transport = packet.getlayer(TCP) or packet.getlayer(UDP)
    protocol = "tcp" if packet.haslayer(TCP) else "udp" if packet.haslayer(UDP) else "ip"
    dns_query = None
    dns = packet.getlayer(DNS)
    if dns and dns.qr == 0 and packet.haslayer(DNSQR):
        raw = packet.getlayer(DNSQR).qname
        dns_query = raw.decode("ascii", errors="replace").rstrip(".")[:255]
    return PacketInfo(str(ip.src), str(ip.dst), protocol,
                      int(transport.sport) if transport else None,
                      int(transport.dport) if transport else None,
                      dns_query, now_utc(), len(packet))


def capture_packets(interface: str, count: int = 20, timeout: float = 5.0) -> list[PacketInfo]:
    """Захватить ограниченное число пакетов выбранного интерфейса без promiscuous режима."""
    if interface not in list_interfaces():
        raise ValueError("Неизвестный интерфейс")
    if not 1 <= count <= 1000 or not 0 < timeout <= 60:
        raise ValueError("Недопустимые ограничения захвата")
    from scapy.sendrecv import sniff
    from scapy.error import Scapy_Exception
    try:
        packets = sniff(iface=interface, count=count, timeout=timeout, store=True, promisc=False,
                        filter="ip or ip6")
    except (OSError, PermissionError, Scapy_Exception) as exc:
        hint = capture_privilege_hint()
        detail = f" {hint}" if hint else ""
        raise PermissionError("Захват пакетов недоступен с текущими правами или без драйвера."
                              f"{detail}") from exc
    return [info for packet in packets if (info := parse_packet(packet)) is not None]


@dataclass
class NetworkRules:
    window_seconds: int = 60
    max_connections: int = 30
    max_distinct_ips: int = 20
    max_repeats: int = 10
    max_dns_queries: int = 30
    suspicious_ips: tuple[str, ...] = ()
    suspicious_dns_suffixes: tuple[str, ...] = ()

    def __post_init__(self):
        for address in self.suspicious_ips:
            ipaddress.ip_address(address)
        if min(self.window_seconds, self.max_connections, self.max_distinct_ips,
               self.max_repeats, self.max_dns_queries) <= 0:
            raise ValueError("Пороги правил должны быть положительными")


class NetworkAnalyzer:
    """Оценивает события в скользящем временном окне без блокировки трафика."""

    def __init__(self, rules: NetworkRules | None = None, clock=None, *,
                 indicators: NetworkIndicators | None = None):
        self.rules = rules or NetworkRules()
        self.indicators = indicators or NetworkIndicators()
        self.clock = clock or time.monotonic
        self._connections: deque[tuple[float, str, int]] = deque()
        self._dns: deque[float] = deque()
        self._flows: dict[tuple, dict] = {}

    def update_rules(self, rules: NetworkRules) -> None:
        self.rules = rules

    def _prune(self, now: float) -> None:
        cutoff = now - self.rules.window_seconds
        while self._connections and self._connections[0][0] < cutoff:
            self._connections.popleft()
        while self._dns and self._dns[0] < cutoff:
            self._dns.popleft()
        self._flows = {key: value for key, value in self._flows.items() if value["last_time"] >= cutoff}

    def flows(self, limit: int = 100) -> list[dict]:
        """Вернуть агрегированные потоки пакетов за текущее окно."""
        self._prune(self.clock())
        return sorted(self._flows.values(), key=lambda item: item["last_time"], reverse=True)[:limit]

    def analyze_connection(self, connection: ConnectionInfo) -> list[Finding]:
        if not connection.remote_ip:
            return []
        now = self.clock()
        self._prune(now)
        self._connections.append((now, connection.remote_ip, connection.remote_port or 0))
        found = []
        if self._is_suspicious_ip(connection.remote_ip):
            found.append(Finding("network", "Network.SuspiciousIP", "high", "Адрес в локальном списке", "suspicious_ip"))
        if len(self._connections) >= self.rules.max_connections:
            found.append(Finding("network", "Network.ConnectionBurst", "medium", "Много соединений за короткое время", "connection_burst"))
        if len({ip for _, ip, _ in self._connections}) >= self.rules.max_distinct_ips:
            found.append(Finding("network", "Network.ManyDestinations", "medium", "Много различных IP-адресов", "many_destinations"))
        if sum(1 for _, ip, port in self._connections if (ip, port) == (connection.remote_ip, connection.remote_port or 0)) >= self.rules.max_repeats:
            found.append(Finding("network", "Network.RepeatedConnection", "low", "Повторные подключения к адресу", "repeated_connection"))
        return found

    def analyze_packet(self, packet: PacketInfo) -> list[Finding]:
        now = self.clock()
        self._prune(now)
        key = (packet.source_ip, packet.source_port, packet.destination_ip, packet.destination_port, packet.protocol)
        flow = self._flows.setdefault(key, {"source_ip": packet.source_ip, "source_port": packet.source_port,
                                            "destination_ip": packet.destination_ip,
                                            "destination_port": packet.destination_port,
                                            "protocol": packet.protocol, "packets": 0, "bytes": 0,
                                            "first_seen": packet.observed_at, "last_seen": packet.observed_at,
                                            "last_time": now})
        flow["packets"] += 1
        flow["bytes"] += packet.length
        flow["last_seen"] = packet.observed_at
        flow["last_time"] = now
        found = [Finding("network", "Network.SuspiciousIP", "high", f"Адрес в локальном списке: {ip}",
                         "suspicious_ip")
                 for ip in dict.fromkeys((packet.source_ip, packet.destination_ip)) if self._is_suspicious_ip(ip)]
        if not packet.dns_query:
            return found
        self._dns.append(now)
        domain = packet.dns_query.lower().rstrip(".")
        if self.indicators.contains_domain(domain) or any(
            domain == suffix or domain.endswith("." + suffix)
            for suffix in (entry.lower().strip(".") for entry in self.rules.suspicious_dns_suffixes)
        ):
            found.append(Finding("network", "Network.SuspiciousDNS", "high", "Домен в локальном списке", "suspicious_dns"))
        if len(self._dns) >= self.rules.max_dns_queries:
            found.append(Finding("network", "Network.DNSBurst", "medium", "Много DNS-запросов", "dns_burst"))
        return found

    def _is_suspicious_ip(self, address: str) -> bool:
        return address in self.rules.suspicious_ips or self.indicators.contains_ip(address)

    def analyze_pcap(self, path: str | Path, limit: int = 10000) -> dict:
        """Разобрать сохранённый файл захвата (pcap/pcapng) тем же конвейером правил."""
        if not 1 <= limit <= 1_000_000:
            raise ValueError("Недопустимый предел пакетов")
        try:
            from scapy.utils import rdpcap
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("Для разбора PCAP установите scapy") from exc
        from pathlib import Path as _Path
        file = _Path(path)
        if not file.is_file():
            raise ValueError("Файл PCAP не найден")
        analyzed: list[dict] = []
        findings_total = 0
        parsed = 0
        for index, packet in enumerate(rdpcap(str(file))):
            if index >= limit:
                break
            info = parse_packet(packet)
            if info is None:
                continue
            parsed += 1
            found = self.analyze_packet(info)
            if found:
                findings_total += len(found)
                analyzed.append({"packet": info.to_dict(),
                                 "findings": [finding.to_dict() for finding in found]})
        return {"file": str(file), "packets_analyzed": parsed,
                "flows": len(self._flows), "suspicious": analyzed, "findings_total": findings_total}
