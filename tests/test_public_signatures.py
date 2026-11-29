import json
import subprocess
import sys
from pathlib import Path

from viruswall.core import VirusWall
from viruswall.scanner import FileScanner
from viruswall.signatures import EICAR_SHA256, SignatureDatabase

ROOT = Path(__file__).resolve().parents[1]


def test_public_signature_database():
    database = SignatureDatabase(ROOT / "data" / "signatures.json")
    entries = database.list()
    assert len(entries) == 17993
    assert entries[EICAR_SHA256] == {"name": "EICAR-Test-File", "category": "test", "source": "EICAR"}
    assert sum(item["category"] == "stalkerware" for item in entries.values()) == 3228
    assert sum(item["category"] == "apt" for item in entries.values()) == 270
    assert sum(item["category"] == "malware" for item in entries.values()) == 14494


def test_new_data_dir_starts_with_public_signatures(tmp_path):
    app = VirusWall(tmp_path)
    try:
        bundled = SignatureDatabase(ROOT / "data" / "signatures.json")
        assert app.signatures.list() == bundled.list()
        assert app.signatures.list_patterns() == bundled.list_patterns()
        assert app.signatures.remove(EICAR_SHA256)
        app.signatures.reload()
        assert app.signatures.lookup(EICAR_SHA256) is None
    finally:
        app.lock.release()


def test_public_byte_patterns_detect_embedded_markers(tmp_path):
    database = SignatureDatabase(ROOT / "data" / "signatures.json")
    patterns = [item for item in database.list_patterns() if item["category"] == "test"]
    assert {item["name"] for item in patterns} == {"EICAR-Test-Pattern", "ClamAV-Unit-Test-Pattern"}
    scanner = FileScanner(database)
    sample = tmp_path / "sample.txt"
    for item in patterns:
        marker = bytes.fromhex(item["pattern"])
        assert item["category"] == "test"
        sample.write_bytes(b"Pattern check: " + marker.lower() + b"\n")
        result = scanner.scan_file(sample)
        assert database.lookup(result.sha256) is None
        assert (result.status, result.threat_name) == ("threat", item["name"])

    sample.write_bytes(b"Pattern check: ordinary text\n")
    assert scanner.scan_file(sample).status == "clean"


def test_lmd_patterns_use_exact_bytes():
    database = SignatureDatabase(ROOT / "data" / "signatures.json")
    patterns = [item for item in database.list_patterns() if item["name"].startswith("LMD.")]
    assert len(patterns) == 40
    assert len({item["name"] for item in patterns}) == 40
    assert len({item["pattern"] for item in patterns}) == 40
    for item in patterns:
        assert item["mode"] == "exact"
        assert item["category"] == "malware"
        marker = bytes.fromhex(item["pattern"])
        assert database.match_sample(b"prefix " + marker + b" suffix") == [item]
        changed = marker.swapcase()
        if changed != marker:
            assert item not in database.match_sample(changed)


def test_import_signatures_script(tmp_path):
    source = tmp_path / "source.json"
    source.write_text(json.dumps({
        "version": 2,
        "signatures": {"a" * 64: {"name": "Lab.Import", "category": "test"}},
        "patterns": [],
    }), encoding="utf-8")
    data_dir = tmp_path / "data"
    result = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "import_signatures.py"),
         "--source", str(source), "--data-dir", str(data_dir)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    database = SignatureDatabase(data_dir / "signatures.json")
    assert database.lookup("a" * 64) == {"name": "Lab.Import", "category": "test"}
    assert database.lookup(EICAR_SHA256)["name"] == "EICAR-Test-File"
