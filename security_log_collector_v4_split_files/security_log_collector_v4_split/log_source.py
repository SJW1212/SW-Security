from __future__ import annotations

from dataclasses import dataclass

@dataclass(frozen=True)
class LogSource:
    key: str
    source_name: str
    log_name: str
    description: str
