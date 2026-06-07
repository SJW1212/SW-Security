from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

@dataclass
class NormalizedEvent:
    event_uid: str
    source_name: str
    log_name: str
    record_id: str
    time_created: str
    event_id: int
    provider_name: str
    level: str
    machine_name: str
    message: str

    category: str
    risk_score: int
    risk_level: str
    reasons: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)

    event_data: Dict[str, Any] = field(default_factory=dict)
    extracted: Dict[str, Any] = field(default_factory=dict)
    correlation_key: str = ""
