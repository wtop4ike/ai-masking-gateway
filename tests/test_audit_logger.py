"""Tests for src/audit/logger.py (class AuditLogger). Run: pytest -q"""

import json
from pathlib import Path

import pytest

from src.audit.logger import AuditLogger


@pytest.fixture
def logger(tmp_path):
    """Fresh logger in an isolated tmp-directory (key 32 bytes)."""
    key = tmp_path / "master.key"
    key.write_bytes(b"k" * 32)
    return AuditLogger(master_key_path=key, log_dir=tmp_path / "logs")


def _read_jsonl(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_first_entry_has_genesis(logger):
    logger.log_audit_event(actor="admin", action="LOGIN", resource="/admin")

    entries = _read_jsonl(logger.get_audit_log_path())
    assert len(entries) == 1
    assert entries[0]["prev_hmac"] == "genesis"
    assert "hmac" in entries[0]
    assert entries[0]["actor"] == "admin"
    assert entries[0]["action"] == "LOGIN"


def test_second_entry_links_to_first(logger):
    logger.log_audit_event(actor="admin", action="A", resource="/a")
    logger.log_audit_event(actor="admin", action="B", resource="/b")

    e1, e2 = _read_jsonl(logger.get_audit_log_path())
    assert e2["prev_hmac"] == e1["hmac"]


def test_security_log_format(logger):
    logger.log_security_event(
        level="CRITICAL",
        threat_type="bruteforce",
        source_ip="1.2.3.4",
        details="too many failed attempts",
    )

    sec_path = logger.log_dir / "security" / "security.log"
    lines = [
        line
        for line in sec_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["level"] == "CRITICAL"
    assert rec["threat_type"] == "bruteforce"
    assert rec["source_ip"] == "1.2.3.4"
    assert rec["details"] == "too many failed attempts"
    assert "timestamp" in rec
