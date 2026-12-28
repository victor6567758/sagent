"""Safe audit logging.

Logs are also a leakage channel. After an incident you need facts,
not assumptions. Both are satisfied by logging IDs, decisions and outcomes, never raw text.

Rules enforced here:
  * fields called prompt / response / text / args / output ... are replaced by a keyed fingerprint
  * every other string value is scrubbed with the same detectors the guardrails use
  * the placeholder vault is never passed to the logger
"""
import hashlib
import hmac
import json
import logging
import os
import time
from typing import Any

from .detectors import Detector

FORBIDDEN_KEYS = {"prompt", "response", "text", "attachment", "attachments", "secret", "secrets",
                  "mapping", "vault", "payload", "args", "output", "content", "messages"}

# Per-process random key: fingerprints cannot be reversed with a lookup table.
_FINGERPRINT_KEY = os.urandom(16)
logger = logging.getLogger("secure_agent.audit")


class AuditLogger:
    """Writes structured audit records (IDs, decisions, outcomes) to memory, the log and an optional file."""

    def __init__(self, path: str | None = None, detector: Detector | None = None,
                 max_value_chars: int = 200) -> None:
        self.events: list[dict[str, Any]] = []   # in-memory copy, handy for tests and demos
        self.path = path
        self.detector = detector or Detector()
        self.max_value_chars = max_value_chars

    def log(self, event: str, **fields: Any) -> dict[str, Any]:
        """Record one event. Fields named in FORBIDDEN_KEYS are stored only as fingerprints."""
        record: dict[str, Any] = {"ts": round(time.time(), 3), "event": event}
        for key, value in fields.items():
            if key.lower() in FORBIDDEN_KEYS:
                record[f"{key}_fp"] = self.fingerprint(value)     # never the value itself
            elif isinstance(value, str):
                record[key] = self.scrub(value)                   # defence in depth
            else:
                record[key] = value
        self.events.append(record)
        line = json.dumps(record, default=str)
        logger.info(line)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return record

    def fingerprint(self, value: Any) -> dict[str, Any]:
        """Return a short keyed hash and length: lets you correlate events without storing the value."""
        raw = str(value)
        digest = hmac.new(_FINGERPRINT_KEY, raw.encode(), hashlib.sha256).hexdigest()
        return {"hmac8": digest[:8], "len": len(raw)}

    def scrub(self, value: str) -> str:
        """Redact detected secrets and personal data in a string, then cut it to `max_value_chars`."""
        for f in sorted(self.detector.find(value), key=lambda x: x.start, reverse=True):
            value = value[:f.start] + f"[REDACTED_{f.kind.upper()}]" + value[f.end:]
        limit = self.max_value_chars
        return value if len(value) <= limit else value[:limit] + "..."
