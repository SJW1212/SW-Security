from __future__ import annotations

from typing import Dict, List

from .normalized_event import NormalizedEvent
from .security_case import SecurityCase
from .text_utils import TextUtils

class MarkdownReportGenerator:
    def generate(self, cases: List[SecurityCase], normalized_events: List[NormalizedEvent], warnings: List[str]) -> str:
        lines: List[str] = []

        total = len(normalized_events)
        high_or_more = len([e for e in normalized_events if e.risk_score >= 7])
        medium_or_more = len([e for e in normalized_events if e.risk_score >= 4])
        critical = len([e for e in normalized_events if e.risk_score >= 9])
        category_counter = self.build_category_counter(normalized_events)
        source_counter = self.build_source_counter(normalized_events)

        collector_self_count = category_counter.get("collector_self_event", 0)
        benign_task_count = category_counter.get("benign_windows_scheduled_task", 0)

        lines.append("# 로컬 Windows 보안 로그 분석 보고서 - OOP v4 Suricata DNS + LLM")
        lines.append("")
        lines.append(f"- 생성 시각: `{TextUtils.now_iso()}`")
        lines.append(f"- 전체 정규화 이벤트 수: `{total}`")
        lines.append(f"- MEDIUM 이상 이벤트 수: `{medium_or_more}`")
        lines.append(f"- HIGH 이상 이벤트 수: `{high_or_more}`")
        lines.append(f"- CRITICAL 이벤트 수: `{critical}`")
        lines.append(f"- 생성된 사건 Case 수: `{len(cases)}`")
        lines.append(f"- 수집기 자기 이벤트 하향 처리: `{collector_self_count}`")
        lines.append(f"- 정상 Windows 예약 작업 하향 처리: `{benign_task_count}`")
        lines.append("")

        if warnings:
            lines.append("## 0. 수집 경고")
            lines.append("")
            for warning in warnings:
                lines.append(f"- {warning}")
            lines.append("")

        lines.append("## 1. 핵심 결론")
        lines.append("")

        if not cases:
            lines.append("- 현재 수집 범위와 룰 기준에서는 HIGH 이상 사건이 생성되지 않았습니다.")
            lines.append("- 이는 시스템이 완전히 안전하다는 뜻이 아니라, 현재 수집 범위와 현재 룰 기준에서 고위험 이벤트가 탐지되지 않았다는 의미입니다.")
            if collector_self_count or benign_task_count:
                lines.append(f"- 오탐 가능성이 높은 수집기 자기 이벤트 `{collector_self_count}`건과 정상 Windows 예약 작업 `{benign_task_count}`건은 위험도 하향 처리되었습니다.")
        else:
            top = cases[0]
            lines.append(f"- 가장 높은 위험 사건은 `{top.case_id}`입니다.")
            lines.append(f"- 유형: `{top.category}`")
            lines.append(f"- 위험도: `{top.risk_level}` / 점수 `{top.max_risk_score}/10`")
            lines.append(f"- 이벤트 수: `{top.event_count}`")
            lines.append(f"- 요약: {top.summary}")

        lines.append("")
        lines.append("## 2. 로그 소스 분포")
        lines.append("")
        lines.append("| Source | Count |")
        lines.append("|---|---:|")
        for source, count in source_counter.items():
            lines.append(f"| {source} | {count} |")

        lines.append("")
        lines.append("## 3. 카테고리 분포 Top 20")
        lines.append("")
        lines.append("| Category | Count |")
        lines.append("|---|---:|")
        for category, count in list(category_counter.items())[:20]:
            lines.append(f"| {category} | {count} |")

        lines.append("")
        lines.append("## 4. 사건 목록")
        lines.append("")

        if cases:
            lines.append("| Case ID | 위험도 | 점수 | 카테고리 | 이벤트 수 | 시작 | 종료 |")
            lines.append("|---|---:|---:|---|---:|---|---|")
            for c in cases:
                lines.append(
                    f"| {c.case_id} | {c.risk_level} | {c.max_risk_score} | "
                    f"{c.category} | {c.event_count} | {c.start_time} | {c.end_time} |"
                )
        else:
            lines.append("- 사건 없음")

        lines.append("")
        lines.append("## 5. 사건별 상세")
        lines.append("")

        for c in cases[:20]:
            lines.append(f"### {c.case_id} - {c.category}")
            lines.append("")
            lines.append(f"- 위험도: `{c.risk_level}`")
            lines.append(f"- 최대 위험 점수: `{c.max_risk_score}/10`")
            lines.append(f"- 호스트: `{c.machine_name}`")
            lines.append(f"- 시간 범위: `{c.start_time}` ~ `{c.end_time}`")
            lines.append(f"- 상관 키: `{c.correlation_key}`")
            lines.append(f"- 관련 Event ID: `{c.event_ids}`")
            lines.append(f"- 로그 소스: `{c.source_names}`")
            lines.append(f"- MITRE 후보: `{c.mitre_techniques}`")
            lines.append(f"- 요약: {c.summary}")
            lines.append("")
            lines.append("#### 증거 이벤트")
            lines.append("")

            for idx, ev in enumerate(c.evidence[:8], start=1):
                lines.append(f"{idx}. `{ev['time_created']}` / `{ev['source_name']}` / Event ID `{ev['event_id']}`")
                lines.append(f"   - 위험도: `{ev['risk_level']}` / `{ev['risk_score']}`")
                lines.append(f"   - 카테고리: `{ev['category']}`")
                lines.append(f"   - 근거: {', '.join(ev.get('reasons', []))}")

                extracted = ev.get("extracted", {})
                if extracted:
                    lines.append("   - 주요 추출 필드:")
                    for key, value in extracted.items():
                        value_text = TextUtils.truncate_text(str(value), 220)
                        lines.append(f"     - `{key}`: `{value_text}`")

                message_excerpt = ev.get("message_excerpt", "")
                if message_excerpt:
                    lines.append(f"   - 메시지 일부: {TextUtils.truncate_text(message_excerpt, 500)}")
                lines.append("")

        lines.append("## 6. 한계")
        lines.append("")
        lines.append("- 이 보고서는 Windows Event Log 기반 분석이므로 메모리 공격, 파일리스 공격, 암호화된 네트워크 내부 내용은 직접 확인하지 못합니다.")
        lines.append("- Sysmon 설정이 기본값이면 네트워크, DNS, 파일, 레지스트리 이벤트가 충분히 기록되지 않을 수 있습니다.")
        lines.append("- 위험 점수는 룰 기반 휴리스틱이므로 오탐과 미탐이 모두 가능합니다.")
        lines.append("- 정상 Windows 작업 allowlist는 환경에 따라 계속 보강해야 합니다.")
        lines.append("- 최종 판단은 원본 로그, 실행 파일 서명, 네트워크 연결, 사용자 행위 확인과 함께 해야 합니다.")

        return "\n".join(lines)

    def build_category_counter(self, events: List[NormalizedEvent]) -> Dict[str, int]:
        result: Dict[str, int] = {}
        for event in events:
            result[event.category] = result.get(event.category, 0) + 1
        return dict(sorted(result.items(), key=lambda x: x[1], reverse=True))

    def build_source_counter(self, events: List[NormalizedEvent]) -> Dict[str, int]:
        result: Dict[str, int] = {}
        for event in events:
            result[event.source_name] = result.get(event.source_name, 0) + 1
        return dict(sorted(result.items(), key=lambda x: x[1], reverse=True))
