from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

@dataclass
class AnalyzerConfig:
    max_events: int = 1000       # 0이면 개수 제한 없음
    output: str = "security_output_oop_v4_suricata_dns_llm"
    sources: str = "all"
    min_risk_score: int = 7
    case_gap_minutes: int = 10
    llm_max_cases: int = 20
    since_hours: Optional[int] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    exclude_last_minutes: int = 0

    # Suricata EVE JSON DNS log options
    suricata_eve_json: Optional[str] = None
    suricata_max_records: int = 0        # 0이면 제한 없음
    suricata_include_alert_dns: bool = False

    # LLM explanatory report options
    enable_llm_report: bool = False
    llm_provider: str = "openai"
    llm_model: str = "gpt-5.4-mini"
    llm_api_key_env: str = "OPENAI_API_KEY"
    llm_base_url: str = "https://api.openai.com/v1/responses"
    llm_timeout: int = 120
    llm_max_input_chars: int = 60000
    llm_max_output_tokens: int = 2500
