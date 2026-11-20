import json
import pytest
from src.audit.hmac_chain import HMACChainManager

KEY = b"test-key-aa-bbbbb-cccc-ddddddd!!"


def test_genesis(tmp_path):
    m = HMACChainManager(KEY, tmp_path / "a.log")
    assert m.last_hmac == "genesis"


def test_chain_linking(tmp_path):
    m = HMACChainManager(KEY, tmp_path / "a.log")
    s1 = m.sign({"act": "1"})
    s2 = m.sign({"act": "2"})
    assert s2["prev_hmac"] == s1["hmac"]


def test_restart(tmp_path):
    f = tmp_path / "a.log"
    m1 = HMACChainManager(KEY, f)
    s1 = m1.sign({"act": "1"})
    f.write_text(json.dumps(s1))
    assert (
        HMACChainManager(KEY, f).sign({"act": "2"})["prev_hmac"] == s1["hmac"]
    )


def test_determinism(tmp_path):
    m1 = HMACChainManager(KEY, tmp_path / "a.log")
    m2 = HMACChainManager(KEY, tmp_path / "b.log")
    assert m1.sign({"act": "1"})["hmac"] == m2.sign({"act": "1"})["hmac"]


def test_field_order(tmp_path):
    m1 = HMACChainManager(KEY, tmp_path / "a.log")
    m2 = HMACChainManager(KEY, tmp_path / "b.log")
    assert (
        m1.sign({"a": 1, "b": 2})["hmac"] == m2.sign({"b": 2, "a": 1})["hmac"]
    )


def test_verify_existing_chain(tmp_path):
    path = tmp_path / "audit.log"
    manager = HMACChainManager(KEY, path)
    records = [manager.sign({"action": "login"}) for _ in range(3)]
    path.write_text("\n".join(map(json.dumps, records)), encoding="utf-8")
    assert HMACChainManager(KEY, path).last_hmac == records[-1]["hmac"]


def test_sign_rejects_invalid_data(tmp_path):
    manager = HMACChainManager(KEY, tmp_path / "audit.log")

    with pytest.raises(TypeError):
        manager.sign({"action": object()})

    assert manager.last_hmac == "genesis"


@pytest.mark.parametrize(
    ("change", "line_number"),
    [("edit", 1), ("remove", 2), ("reorder", 1), ("invalid_json", 3)],
)
def test_restart_rejects_damaged_chain(tmp_path, change, line_number):
    path = tmp_path / "audit.log"
    manager = HMACChainManager(KEY, path)
    records = [manager.sign({"action": i}) for i in range(3)]
    if change == "edit":
        records[0]["action"] = 42
    elif change == "remove":
        del records[1]
    elif change == "reorder":
        records.reverse()
    lines = list(map(json.dumps, records))
    if change == "invalid_json":
        lines[-1] = "{"
    path.write_text("\n".join(lines), encoding="utf-8")
    with pytest.raises(ValueError, match=f"Line {line_number}:"):
        HMACChainManager(KEY, path)


def test_verify_chain_directly(tmp_path):
    path = tmp_path / "audit.log"
    manager = HMACChainManager(KEY, path)
    record = manager.sign({"action": "original"})
    path.write_text(json.dumps(record), encoding="utf-8")
    assert manager.verify_chain() == record["hmac"]

    record["action"] = "modified"
    path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(ValueError, match="Line 1:"):
        manager.verify_chain()


def test_audit_logger_rejects_truncated_tail(tmp_path):
    """Test startup with a full log and rejection after truncation."""
    from src.audit.logger import AuditLogger

    key = tmp_path / "master.key"
    key.write_bytes(b"k" * 32)
    logger = AuditLogger(key, tmp_path / "logs")
    journal = logger.get_audit_log_path()
    logger.log_audit_event("client", "first", "/")
    logger.log_audit_event("client", "second", "/")
    logger.close()
    AuditLogger(key, tmp_path / "logs").close()

    first_line = journal.read_text(encoding="utf-8").splitlines()[0]
    journal.write_text(first_line + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="checkpoint"):
        AuditLogger(key, tmp_path / "logs")
