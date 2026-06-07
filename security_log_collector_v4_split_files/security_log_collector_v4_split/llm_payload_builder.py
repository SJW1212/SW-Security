from __future__ import annotations

from dataclasses import asdict
from typing import Any, Dict, List

from .normalized_event import NormalizedEvent
from .security_case import SecurityCase
from .text_utils import TextUtils

class LLMPayloadBuilder:
    def __init__(self, max_cases: int = 20):
        self.max_cases = max_cases

    def build(self, cases: List[SecurityCase], normalized_events: List[NormalizedEvent]) -> Dict[str, Any]:
        top_cases = cases[: self.max_cases]

        return {
            "metadata": {
                "generated_at": TextUtils.now_iso(),
                "purpose": "local_windows_security_log_analysis",
                "collector_version": "oop_v4_suricata_dns_llm",
                "note": (
                    "이 payload는 LLM 보고서 생성을 위한 요약 입력입니다. "
                    "원본 전체 로그가 아니라 위험 이벤트와 사건 중심 요약입니다."
                ),
            },
            "statistics": {
                "total_normalized_events": len(normalized_events),
                "total_cases": len(cases),
                "risk_distribution": self.build_distribution(normalized_events, "risk_level"),
                "source_distribution": self.build_distribution(normalized_events, "source_name"),
                "category_distribution": self.build_distribution(normalized_events, "category"),
                "suppressed_noise": {
                    "collector_self_event": self.count_category(normalized_events, "collector_self_event"),
                    "benign_windows_scheduled_task": self.count_category(normalized_events, "benign_windows_scheduled_task"),
                },
            },
            "analysis_instruction_for_llm": {
                "role": "보안 분석가",
                "task": [
                    "각 case의 공격 가능성과 오탐 가능성을 분리해서 평가하라.",
                    "증거 이벤트의 Event ID, 명령줄, 프로세스, 계정, IP, 도메인, 레지스트리 필드를 근거로 사용하라.",
                    "근거가 부족한 내용은 추정으로 표시하라.",
                    "위험도가 높은 case부터 우선순위를 매겨라.",
                    "사용자가 바로 실행할 수 있는 대응 조치를 제시하라.",
                ],
                "output_format": [
                    "1. 전체 요약",
                    "2. 고위험 사건 우선순위",
                    "3. 사건별 근거",
                    "4. 오탐 가능성",
                    "5. 권장 대응",
                    "6. 추가 확인 항목",
                ],
            },
            "cases": [asdict(c) for c in top_cases],
        }

    def build_distribution(self, events: List[NormalizedEvent], attr: str) -> Dict[str, int]:
        result: Dict[str, int] = {}
        for event in events:
            value = str(getattr(event, attr, "") or "unknown")
            result[value] = result.get(value, 0) + 1
        return dict(sorted(result.items(), key=lambda x: x[1], reverse=True))

    def count_category(self, events: List[NormalizedEvent], category: str) -> int:
        return sum(1 for e in events if e.category == category)
