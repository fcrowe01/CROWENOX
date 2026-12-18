"""Common event/alert schema shared by parsers and detectors (ECS-inspired)."""
import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, IPvAnyAddress, field_validator

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def _sanitize(value):
    """Neutralise control characters in attacker-controlled strings (log injection)."""
    return _CONTROL_CHARS.sub("?", value) if isinstance(value, str) else value


class Event(BaseModel):
    """Normalised event. Detectors only ever see this, never raw log lines."""

    model_config = ConfigDict(frozen=True)

    event_id: str
    ts: datetime
    host: str
    src_ip: IPvAnyAddress | None = None
    user: str | None = None
    action: str  # e.g. "ssh_login", "ssh_invalid_user"
    outcome: Literal["success", "failure", "unknown"]
    raw: str

    @field_validator("host", "user", "action", "raw", mode="before")
    @classmethod
    def sanitize_strings(cls, value):
        return _sanitize(value)


class Alert(BaseModel):
    """Structured alert; evidence is referenced by event_id."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    severity: Literal["low", "medium", "high", "critical"]
    ts: datetime  # timestamp of the event that triggered the alert
    window_start: datetime  # oldest event inside the window
    src_ip: IPvAnyAddress
    count: int
    threshold: int
    window_seconds: int
    users: list[str]
    event_ids: list[str]
    dedup_key: str
