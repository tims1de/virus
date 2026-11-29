#!/usr/bin/env python3
"""Собрать локальную JSON-базу из текстовых списков IP, CIDR и DNS-имён."""

import argparse
from collections import Counter
from ipaddress import ip_address, ip_network
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from viruswall.paths import BUNDLED_NETWORK_INDICATORS
from viruswall.signatures import atomic_json


DNS_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\Z")


def build(ip_file: Path, domain_file: Path, output: Path) -> dict:
    indicators: dict[str, set[str]] = {"ips": set(), "networks": set(), "domains": set()}
    skipped: Counter[str] = Counter()
    for path in (ip_file, domain_file):
        with path.open(encoding="utf-8-sig") as stream:
            for line in stream:
                value = line.strip()
                if not value or value.startswith(("#", ";")):
                    continue
                if value.lower().startswith(("http://", "https://")):
                    skipped["urls"] += 1
                    continue
                if "/" in value:
                    try:
                        indicators["networks"].add(str(ip_network(value, strict=False)))
                    except ValueError:
                        skipped["invalid"] += 1
                    continue
                try:
                    indicators["ips"].add(str(ip_address(value)))
                    continue
                except ValueError:
                    pass
                if path == domain_file:
                    try:
                        domain = value.rstrip(".").encode("idna").decode("ascii").lower()
                    except UnicodeError:
                        domain = ""
                    if len(domain) <= 253 and "." in domain and all(
                        DNS_LABEL.fullmatch(label) for label in domain.split(".")
                    ):
                        indicators["domains"].add(domain)
                        continue
                skipped["invalid"] += 1

    atomic_json(output, {"version": 1, **{kind: sorted(values) for kind, values in indicators.items()}})
    return {**{kind: len(values) for kind, values in indicators.items()}, "skipped": dict(skipped)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip_file", type=Path)
    parser.add_argument("domain_file", type=Path)
    parser.add_argument("--output", type=Path, default=BUNDLED_NETWORK_INDICATORS)
    args = parser.parse_args()
    print(build(args.ip_file, args.domain_file, args.output))
