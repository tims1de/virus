"""Пути проекта VirusWall: рабочие данные и публичная база лежат внутри репозитория."""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATA_DIR = PROJECT_ROOT / "data"
BUNDLED_SIGNATURES = DEFAULT_DATA_DIR / "signatures.json"
BUNDLED_NETWORK_INDICATORS = DEFAULT_DATA_DIR / "network_indicators.json"
