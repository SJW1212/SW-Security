from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List

@dataclass
class SecurityCase:
    case_id: str
    category: str
    risk_level: str
    max_risk_score: int
    start_time: str
    end_time: str
    machine_name: str
    correlation_key: str
    event_count: int
    event_ids: List[int]
    source_names: List[str]
    mitre_techniques: List[str]
    summary: str
    evidence: List[Dict[str, Any]]
