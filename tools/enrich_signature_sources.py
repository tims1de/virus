#!/usr/bin/env python3
"""Проставить поле source в существующей базе сигнатур по префиксу имени.

Скрипт работает офлайн и нужен для баз, собранных до появления поля source.
Повторный запуск безопасен: уже заполненные источники не изменяются.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from viruswall.signatures import SignatureDatabase

SOURCE_PREFIXES = (
    ("ESET.", "eset/malware-ioc"),
    ("Stalkerware.", "AssoEchap/stalkerware-indicators"),
    ("Amnesty.", "amnestytech/investigations"),
    ("CiscoTalos.", "Cisco-Talos/IOCs"),
    ("Neo23x0.", "Neo23x0/signature-base"),
    ("EICAR", "EICAR"),
)
UNKNOWN_SOURCE = "unknown"


def infer_source(name: str) -> str:
    for prefix, source in SOURCE_PREFIXES:
        if name.startswith(prefix):
            return source
    return UNKNOWN_SOURCE


def enrich(database_path: Path, dry_run: bool = False) -> dict:
    payload = json.loads(database_path.read_text(encoding="utf-8"))
    signatures = payload.get("signatures")
    if not isinstance(signatures, dict):
        raise SystemExit("Файл не содержит объект signatures")
    filled = 0
    missing = 0
    for item in signatures.values():
        if not isinstance(item, dict):
            continue
        source = item.get("source")
        if isinstance(source, str) and source.strip():
            continue
        item["source"] = infer_source(str(item.get("name", "")))
        filled += 1
        if item["source"] == UNKNOWN_SOURCE:
            missing += 1
    if not dry_run and filled:
        database = SignatureDatabase(database_path)
        database.update({"signatures": signatures, "patterns": payload.get("patterns", [])})
    return {
        "database": str(database_path),
        "filled": filled,
        "unknown": missing,
        "total": len(signatures),
        "dry_run": dry_run,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Заполнить источники сигнатур VirusWall")
    parser.add_argument("--database", type=Path,
                        default=ROOT / "data" / "signatures.json")
    parser.add_argument("--dry-run", action="store_true",
                        help="только показать, сколько записей будет дополнено")
    args = parser.parse_args(argv)
    result = enrich(args.database.expanduser().absolute(), args.dry_run)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
