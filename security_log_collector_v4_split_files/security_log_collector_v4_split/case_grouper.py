from __future__ import annotations

from typing import Any, Dict, List

from .normalized_event import NormalizedEvent
from .security_case import SecurityCase
from .text_utils import TextUtils

class CaseGrouper:
    def __init__(self, min_risk_score: int = 7, case_gap_minutes: int = 10):
        self.min_risk_score = min_risk_score
        self.case_gap_minutes = case_gap_minutes

    def group(self, events: List[NormalizedEvent]) -> List[SecurityCase]:
        filtered = [e for e in events if e.risk_score >= self.min_risk_score]
        filtered.sort(key=lambda e: TextUtils.parse_datetime(e.time_created))

        cases: List[SecurityCase] = []
        active_groups: Dict[str, List[NormalizedEvent]] = {}

        for event in filtered:
            key = event.correlation_key
            curr_time = TextUtils.parse_datetime(event.time_created)

            if key not in active_groups:
                active_groups[key] = [event]
                continue

            group = active_groups[key]
            prev_time = TextUtils.parse_datetime(group[-1].time_created)
            gap_seconds = abs((curr_time - prev_time).total_seconds())

            if gap_seconds <= self.case_gap_minutes * 60:
                group.append(event)
            else:
                self.flush_group(group, cases)
                active_groups[key] = [event]

        for group in active_groups.values():
            self.flush_group(group, cases)

        cases.sort(
            key=lambda c: (c.max_risk_score, c.event_count, TextUtils.parse_datetime(c.start_time)),
            reverse=True,
        )

        for idx, case in enumerate(cases, start=1):
            case.case_id = f"CASE-{idx:04d}"

        return cases

    def flush_group(self, group: List[NormalizedEvent], cases: List[SecurityCase]) -> None:
        if not group:
            return

        group_sorted = sorted(group, key=lambda e: TextUtils.parse_datetime(e.time_created))
        max_risk = max(e.risk_score for e in group_sorted)
        category = group_sorted[0].category
        machine_name = group_sorted[0].machine_name
        correlation_key = group_sorted[0].correlation_key
        start_time = group_sorted[0].time_created
        end_time = group_sorted[-1].time_created
        event_ids = sorted(set(e.event_id for e in group_sorted))
        source_names = sorted(set(e.source_name for e in group_sorted))
        mitre_techniques = TextUtils.unique_sorted(t for e in group_sorted for t in e.mitre_techniques)

        evidence = []
        for e in group_sorted[:30]:
            evidence.append(
                {
                    "time_created": e.time_created,
                    "source_name": e.source_name,
                    "log_name": e.log_name,
                    "record_id": e.record_id,
                    "event_id": e.event_id,
                    "risk_score": e.risk_score,
                    "risk_level": e.risk_level,
                    "category": e.category,
                    "reasons": e.reasons,
                    "mitre_techniques": e.mitre_techniques,
                    "extracted": e.extracted,
                    "message_excerpt": TextUtils.truncate_text(e.message, 700),
                }
            )

        summary = (
            f"{machine_name or 'unknown-host'}에서 {category} 유형의 보안 이벤트가 "
            f"{len(group_sorted)}건 관찰되었습니다. 최대 위험 점수는 {max_risk}/10이며, "
            f"관련 Event ID는 {event_ids}, 로그 소스는 {source_names}, 상관 키는 {correlation_key}입니다."
        )

        cases.append(
            SecurityCase(
                case_id=f"CASE-{len(cases) + 1:04d}",
                category=category,
                risk_level=TextUtils.risk_level_from_score(max_risk),
                max_risk_score=max_risk,
                start_time=start_time,
                end_time=end_time,
                machine_name=machine_name,
                correlation_key=correlation_key,
                event_count=len(group_sorted),
                event_ids=event_ids,
                source_names=source_names,
                mitre_techniques=mitre_techniques,
                summary=summary,
                evidence=evidence,
            )
        )
