"""Signature chain using HMAC-SHA256 for audit events."""

import hashlib
import hmac
import json
from pathlib import Path


class HMACChainManager:
    """Track the HMAC chain state and sign events."""

    def __init__(self, master_key: bytes, log_file: Path):
        """Load chain state from the log.

        @param master_key: Key HMAC in bytes.
        @param log_file: Audit log path.
        """
        self.master_key = master_key
        self.log_file = log_file
        self.last_hmac = self._load_last_hmac()

    def _load_last_hmac(self) -> str:
        """Read the last signature to continue the chain.

        @return: Last signature or genesis, if the entry is unavailable.
        """
        if not self.log_file.exists():

            return "genesis"
        try:
            with open(self.log_file, "r", encoding="utf-8") as f:
                lines = f.readlines()
            if len(lines) == 0:
                return "genesis"
            last_line = lines[-1]
            last_line = last_line.strip()
            if len(last_line) == 0:
                return "genesis"
            last_entry = json.loads(last_line)
            last_hmac_value = last_entry.get("hmac", "genesis")
            return last_hmac_value
        except Exception as e:
            print(e)
            return "genesis"

    def sign(self, event_data: dict) -> dict:
        """Sign an event and update the chain state.

        @param event_data: Mutable event dictionary.
        @return: Original dictionary with fields prev_hmac and hmac.
        """
        event_data["prev_hmac"] = self.last_hmac
        data_to_hash = {}
        for key, value in event_data.items():
            if key != "hmac":
                data_to_hash[key] = value
        canonical_json = json.dumps(
            data_to_hash,
            sort_keys=True,
            ensure_ascii=False
        )
        data_bytes = canonical_json.encode("utf-8")
        hmac_object = hmac.new(
            self.master_key,
            data_bytes,
            hashlib.sha256
        )
        hmac_hex = hmac_object.hexdigest()
        event_data["hmac"] = hmac_hex
        self.last_hmac = hmac_hex
        return event_data
