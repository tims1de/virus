"""Локальные сетевые индикаторы из JSON-базы проекта."""

from bisect import bisect_right
from ipaddress import collapse_addresses, ip_address, ip_network
import json
from pathlib import Path


class NetworkIndicators:
    def __init__(self, ips=(), networks=(), domains=()):
        self.ips = frozenset(map(ip_address, ips))
        self.domains = frozenset(domain.lower().rstrip(".") for domain in domains)
        parsed = [ip_network(network) for network in networks]
        self.networks = {
            version: tuple(collapse_addresses(network for network in parsed if network.version == version))
            for version in (4, 6)
        }

    @classmethod
    def load(cls, path: Path) -> "NetworkIndicators":
        if not path.is_file():
            return cls()
        data = json.loads(path.read_text(encoding="utf-8"))
        keys = ("ips", "networks", "domains")
        if (not isinstance(data, dict) or data.get("version") != 1
                or any(not isinstance(data.get(key), list)
                       or any(not isinstance(item, str) for item in data[key]) for key in keys)):
            raise ValueError("Некорректный формат базы сетевых индикаторов")
        return cls(*(data[key] for key in keys))

    def contains_ip(self, address: str) -> bool:
        try:
            ip = ip_address(address.partition("%")[0])
        except ValueError:
            return False
        if ip in self.ips:
            return True
        networks = self.networks[ip.version]
        index = bisect_right(networks, int(ip), key=lambda network: int(network.network_address)) - 1
        return index >= 0 and ip in networks[index]

    def contains_domain(self, domain: str) -> bool:
        return domain.lower().rstrip(".") in self.domains
