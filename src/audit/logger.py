"""Application log files."""

from __future__ import annotations

import json
import logging
import uuid
from threading import Lock
from datetime import datetime, timezone
from pathlib import Path

from .hmac_chain import HMACChainManager


class AuditLogger:
    """Manage audit, security and system logs.

    :ivar chain_manager: Audit log signature manager.
    :ivar audit_logger: Action logger.
    :ivar security_logger: Incident logger.
    :ivar system_logger: Application lifecycle logger.
    :ivar master_key_path: Master key path.
    :ivar log_dir: Log directory.
    :ivar _audit_lock: Lock to sign and write events in order.
    :ivar _audit_path: Action log path.
    :ivar _security_path: Incident log path.
    :ivar _system_path: System log path.
    """

    def __init__(
        self,
        master_key_path,
        log_dir="logs",
        *,
        audit_path=None,
        security_path=None,
        system_path=None,
    ):
        """Create logs and load the signing key.

        :param master_key_path: Key file path.
        :param log_dir: Default log directory.
        :param audit_path: Audit log path.
        :param security_path: Incident log path.
        :param system_path: System log path.
        :returns: ``None``.
        :raises OSError: Cannot read key or open logs.
        :raises ValueError: Invalid key length or broken chain HMAC.
        """
        self._audit_lock = Lock()
        self.master_key_path = Path(master_key_path)
        self.log_dir = Path(log_dir)
        self._audit_path = Path(audit_path or self.log_dir / "audit/audit.log")
        self._security_path = Path(
            security_path or self.log_dir / "security/security.log"
        )
        self._system_path = Path(
            system_path or self.log_dir / "system/system.log"
        )
        for path in (self._audit_path, self._security_path, self._system_path):
            path.parent.mkdir(parents=True, exist_ok=True)

        master_key_bytes = self.master_key_path.read_bytes()
        if len(master_key_bytes) != 32:
            raise ValueError("The audit key must contain 32 bytes")
        self.chain_manager = HMACChainManager(
            master_key=master_key_bytes,
            log_file=self._audit_path,
        )
        json_fmt = logging.Formatter("%(message)s")
        uniq = uuid.uuid4().hex[:8]

        self.audit_logger = self._make_logger(
            f"audit.{uniq}", self._audit_path, json_fmt
        )
        self.security_logger = self._make_logger(
            f"security.{uniq}", self._security_path, json_fmt
        )
        self.system_logger = self._make_logger(
            f"system.{uniq}",
            self._system_path,
            logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"),
        )

    @staticmethod
    def _make_logger(
        name: str, path: Path, formatter: logging.Formatter
    ) -> logging.Logger:
        """Create a file logger with the specified format.

        :param name: Logger name.
        :param path: Log file path.
        :param formatter: Entry format.
        :returns: Configured logger.
        """
        logger = logging.getLogger(name)
        logger.setLevel(logging.INFO)
        logger.propagate = False
        for h in list(logger.handlers):
            logger.removeHandler(h)
            try:
                h.close()
            except OSError:
                logging.getLogger(__name__).warning("Failed to close log")
        handler = logging.FileHandler(path, encoding="utf-8")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        return logger

    def log_audit_event(self, actor, action, resource, **extra) -> str:
        """Record an audit event with an HMAC signature.

        :param actor: Actor.
        :param action: Action performed.
        :param resource: Affected resource.
        :param extra: Additional event fields.
        :returns: Event ID.
        """
        event_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()

        data = {
            "timestamp": timestamp,
            "event_id": event_id,
            "actor": actor,
            "action": action,
            "resource": resource,
            **extra,
        }
        # Sign and write events in the same order.
        with self._audit_lock:
            signed = self.chain_manager.sign(data)
            self.audit_logger.info(
                json.dumps(signed, sort_keys=True, ensure_ascii=False)
            )
        return event_id

    def log_security_event(
        self, level, threat_type, source_ip, details
    ) -> None:
        """Record a security event as JSON.

        :param level: Event severity.
        :param threat_type: Threat type.
        :param source_ip: Source IP address.
        :param details: Event description.
        :returns: ``None``.
        """
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": level,
            "threat_type": threat_type,
            "source_ip": source_ip,
            "details": details,
        }
        msg = json.dumps(record, sort_keys=True, ensure_ascii=False)

        lvl = (level or "").upper()
        if lvl == "CRITICAL":
            self.security_logger.critical(msg)
        elif lvl == "ERROR":
            self.security_logger.error(msg)
        else:
            self.security_logger.warning(msg)

    def get_audit_log_path(self) -> Path:
        """Return the audit log path.

        :returns: Path to the audit.log.
        """
        return self._audit_path

    def close(self) -> None:
        """Release file handlers after shutdown.

        :returns: ``None``.
        """
        for logger in (
            self.audit_logger,
            self.security_logger,
            self.system_logger,
        ):
            for handler in list(logger.handlers):
                logger.removeHandler(handler)
                handler.close()
