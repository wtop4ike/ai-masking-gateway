"""Signature chain using HMAC-SHA256 for audit events."""

import hashlib
import hmac
import json
from pathlib import Path


class HMACChainManager:
    """Track the HMAC chain state and sign events.

    :ivar master_key: Secret key for computing HMAC-SHA256.
    :ivar log_file: Path to the audit log in JSON Lines.
    :ivar last_hmac: Last signature or initial marker
        ``genesis``, if the log is empty or missing.
    """

    def __init__(self, master_key: bytes, log_file: Path):
        """Verify the log and load the last signature.

        :param master_key: Secret HMAC key in bytes.
        :param log_file: Path to the audit log in JSON Lines.
        :returns: ``None``.
        :raises OSError: Cannot read the existing log.
        :raises ValueError: Log integrity check failed.
        """
        self.master_key = master_key
        self.log_file = log_file
        self.last_hmac = self.verify_chain()

    def verify_chain(self) -> str:
        """Verify signatures and entry order from the first line.

        :returns: Last verified signature or genesis for an empty
            or missing log.
        :raises ValueError: Corrupt or out-of-order entry.
        :raises OSError: Cannot read log.
        """
        previous = "genesis"
        try:
            stream = self.log_file.open("rb")
        except FileNotFoundError:
            return previous

        with stream:
            for number, line in enumerate(stream, 1):
                try:
                    record = json.loads(line.decode("utf-8"))
                    if not isinstance(record, dict):
                        raise ValueError("expected an object JSON")

                    if record.get("prev_hmac") != previous:
                        raise ValueError("invalid reference to previous entry")

                    signature = record.pop("hmac", None)
                    if (
                        not isinstance(signature, str)
                        or not signature.isascii()
                    ):
                        raise ValueError("invalid signature")

                    expected = self._digest(record)
                    if not hmac.compare_digest(signature, expected):
                        raise ValueError("signature mismatch")

                    previous = signature
                except ValueError as exc:
                    raise ValueError(f"Line {number}: {exc}") from exc

        return previous

    def _digest(self, payload: dict) -> str:
        """Compute the HMAC-SHA256 of the event.

        :param payload: Event fields including prev_hmac and excluding hmac.
        :returns: Hexadecimal signature.
        """
        data = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        return hmac.new(
            self.master_key, data.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def sign(self, event_data: dict) -> dict:
        """Sign an event and update the chain state.

        :param event_data: Mutable event dictionary.
        :returns: The same dictionary populated with prev_hmac and hmac.
        """
        event_data["prev_hmac"] = self.last_hmac
        payload = {
            key: value for key, value in event_data.items() if key != "hmac"
        }
        signature = self._digest(payload)
        event_data["hmac"] = signature
        self.last_hmac = signature
        return event_data
