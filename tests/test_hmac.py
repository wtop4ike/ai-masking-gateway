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
    assert HMACChainManager(KEY, f).sign({"act": "2"})["prev_hmac"] == s1["hmac"]

def test_determinism(tmp_path):
    m1 = HMACChainManager(KEY, tmp_path / "a.log")
    m2 = HMACChainManager(KEY, tmp_path / "b.log")
    assert m1.sign({"act": "1"})["hmac"] == m2.sign({"act": "1"})["hmac"]

def test_field_order(tmp_path):
    m1 = HMACChainManager(KEY, tmp_path / "a.log")
    m2 = HMACChainManager(KEY, tmp_path / "b.log")
    assert m1.sign({"a": 1, "b": 2})["hmac"] == m2.sign({"b": 2, "a": 1})["hmac"]