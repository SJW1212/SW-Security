from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional

from .analyzer_config import AnalyzerConfig
from .case_grouper import CaseGrouper
from .event_normalizer import EventNormalizer
from .llm_explained_report_generator import LLMExplainedReportGenerator
from .llm_payload_builder import LLMPayloadBuilder
from .markdown_report_generator import MarkdownReportGenerator
from .normalized_event import NormalizedEvent
from .powershell_event_collector import PowerShellEventCollector
from .result_writer import ResultWriter
from .security_case import SecurityCase
from .security_rules import SecurityRules
from .suricata_dns_normalizer import SuricataDnsNormalizer
from .suricata_eve_dns_collector import SuricataEveDnsCollector
from .text_utils import TextUtils

class SecurityLogAnalyzer:
    def __init__(
        self,
        config: AnalyzerConfig,
        collector: PowerShellEventCollector,
        normalizer: EventNormalizer,
        grouper: CaseGrouper,
        payload_builder: LLMPayloadBuilder,
        report_generator: MarkdownReportGenerator,
        writer: ResultWriter,
        suricata_collector: Optional[SuricataEveDnsCollector] = None,
        suricata_normalizer: Optional[SuricataDnsNormalizer] = None,
        llm_report_generator: Optional[LLMExplainedReportGenerator] = None,
    ):
        self.config = config
        self.collector = collector
        self.normalizer = normalizer
        self.grouper = grouper
        self.payload_builder = payload_builder
        self.report_generator = report_generator
        self.writer = writer
        self.suricata_collector = suricata_collector
        self.suricata_normalizer = suricata_normalizer
        self.llm_report_generator = llm_report_generator
        self.warnings: List[str] = []
        self.llm_report_created = False

    def run(self) -> int:
        self.validate_environment()
        self.writer.ensure_dirs()

        sources = self.resolve_sources()
        start_time, end_time = self.resolve_time_range()

        self.print_header(start_time, end_time)

        normalized_events = self.collect_and_normalize(sources, start_time, end_time)
        normalized_events.extend(self.collect_and_normalize_suricata(start_time, end_time))
        normalized_events.sort(key=lambda e: TextUtils.parse_datetime(e.time_created), reverse=True)

        findings = [e for e in normalized_events if e.risk_score >= self.config.min_risk_score]
        findings.sort(key=lambda e: (e.risk_score, TextUtils.parse_datetime(e.time_created)), reverse=True)

        cases = self.grouper.group(normalized_events)

        llm_payload = self.payload_builder.build(cases, normalized_events)
        report_md = self.report_generator.generate(cases, normalized_events, self.warnings)

        self.save_results(normalized_events, findings, cases, llm_payload, report_md)

        if self.llm_report_generator is not None:
            created, error = self.llm_report_generator.maybe_generate(
                llm_payload=llm_payload,
                cases=cases,
                normalized_events=normalized_events,
            )
            self.llm_report_created = created
            if error:
                warning = f"LLM 설명형 보고서 생성 실패: {error}"
                print(f"[WARN] {warning}")
                self.warnings.append(warning)
                self.writer.write_json("warnings.json", self.warnings)

        self.print_result(normalized_events, findings, cases)
        return 0

    def validate_environment(self) -> None:
        selected_sources = self.config.sources.strip().lower()
        windows_sources_selected = selected_sources != "none"

        if not TextUtils.is_windows() and windows_sources_selected:
            warning = "현재 OS가 Windows가 아닙니다. Get-WinEvent 기반 Windows 로그 수집은 Windows에서만 정상 동작합니다."
            print(f"[WARN] {warning}")
            self.warnings.append(warning)
            return

        if windows_sources_selected and not self.collector.find_powershell():
            warning = "PowerShell 실행 파일을 찾지 못했습니다."
            print(f"[WARN] {warning}")
            self.warnings.append(warning)

        security_selected = selected_sources == "all" or "security" in [s.strip().lower() for s in selected_sources.split(",")]
        if security_selected and not TextUtils.is_admin_windows():
            warning = (
                "Security 로그는 관리자 권한이 아니면 수집에 실패할 수 있습니다. "
                "관리자 권한 PowerShell 또는 관리자 권한 터미널에서 다시 실행하는 것을 권장합니다."
            )
            print(f"[WARN] {warning}")
            self.warnings.append(warning)

    def resolve_sources(self) -> List[LogSource]:
        source_arg = self.config.sources.strip().lower()
        if source_arg == "none":
            keys = []
        elif source_arg == "all":
            keys = ["security", "defender", "sysmon"]
        else:
            keys = [s.strip().lower() for s in source_arg.split(",") if s.strip()]

        sources = []
        for key in keys:
            if key not in SecurityRules.LOG_SOURCES:
                raise ValueError(f"알 수 없는 로그 소스: {key}. 사용 가능: all, none, security, defender, sysmon")
            sources.append(SecurityRules.LOG_SOURCES[key])
        return sources

    def resolve_time_range(self) -> Tuple[Optional[str], Optional[str]]:
        start_time = self.config.start_time
        end_time = self.config.end_time

        if self.config.since_hours is not None:
            start_dt = datetime.now().astimezone() - timedelta(hours=self.config.since_hours)
            start_time = start_dt.isoformat(timespec="seconds")

        if self.config.exclude_last_minutes > 0 and end_time is None:
            end_dt = datetime.now().astimezone() - timedelta(minutes=self.config.exclude_last_minutes)
            end_time = end_dt.isoformat(timespec="seconds")

        return start_time, end_time

    def collect_and_normalize(self, sources: List[LogSource], start_time: Optional[str], end_time: Optional[str]) -> List[NormalizedEvent]:
        normalized_events: List[NormalizedEvent] = []

        for source in sources:
            print(f"[INFO] Collecting: {source.source_name} / {source.log_name}")

            raw_events, error = self.collector.collect(
                log_name=source.log_name,
                max_events=self.config.max_events,
                start_time=start_time,
                end_time=end_time,
            )

            if error:
                warning = f"{source.source_name} 수집 실패 또는 건너뜀: {error}"
                print(f"[WARN] {warning}")
                self.warnings.append(warning)
                continue

            self.writer.write_raw_events(source.source_name, raw_events)

            success_count = 0
            for raw in raw_events:
                try:
                    normalized = self.normalizer.normalize(raw, source.source_name, source.log_name)
                    normalized_events.append(normalized)
                    success_count += 1
                except Exception as exc:
                    self.warnings.append(f"{source.source_name} 이벤트 정규화 실패: {exc}")

            if len(raw_events) == 0:
                print(f"[OK] {source.source_name}: no events found")
            else:
                print(f"[OK] {source.source_name}: {len(raw_events)} raw events / {success_count} normalized")

        return normalized_events

    def collect_and_normalize_suricata(self, start_time: Optional[str], end_time: Optional[str]) -> List[NormalizedEvent]:
        normalized_events: List[NormalizedEvent] = []

        if not self.config.suricata_eve_json:
            return normalized_events

        if self.suricata_collector is None or self.suricata_normalizer is None:
            warning = "Suricata 수집기/정규화기가 초기화되지 않았습니다."
            print(f"[WARN] {warning}")
            self.warnings.append(warning)
            return normalized_events

        print(f"[INFO] Collecting: suricata_dns / {self.config.suricata_eve_json}")

        raw_events, error = self.suricata_collector.collect(
            eve_json_path=self.config.suricata_eve_json,
            start_time=start_time,
            end_time=end_time,
            max_records=self.config.suricata_max_records,
            include_alert_dns=self.config.suricata_include_alert_dns,
        )

        if error:
            # 일부 라인 파싱 실패는 raw_events가 있으면 경고만 남기고 계속 진행
            warning = f"suricata_dns 수집 경고: {error}"
            print(f"[WARN] {warning}")
            self.warnings.append(warning)

        self.writer.write_raw_events("suricata_dns", raw_events)

        success_count = 0
        for raw in raw_events:
            try:
                normalized = self.suricata_normalizer.normalize(raw, self.config.suricata_eve_json)
                normalized_events.append(normalized)
                success_count += 1
            except Exception as exc:
                self.warnings.append(f"suricata_dns 이벤트 정규화 실패: {exc}")

        if len(raw_events) == 0:
            print("[OK] suricata_dns: no events found")
        else:
            print(f"[OK] suricata_dns: {len(raw_events)} raw events / {success_count} normalized")

        return normalized_events

    def save_results(
        self,
        normalized_events: List[NormalizedEvent],
        findings: List[NormalizedEvent],
        cases: List[SecurityCase],
        llm_payload: Dict[str, Any],
        report_md: str,
    ) -> None:
        self.writer.write_json("normalized_events.json", [asdict(e) for e in normalized_events])
        self.writer.write_json("findings.json", [asdict(e) for e in findings])
        self.writer.write_json("case_summary.json", [asdict(c) for c in cases])
        self.writer.write_json("llm_payload.json", llm_payload)
        self.writer.write_text("security_report.md", report_md)

        if self.warnings:
            self.writer.write_json("warnings.json", self.warnings)

    def print_header(self, start_time: Optional[str], end_time: Optional[str]) -> None:
        max_events_text = "unlimited" if self.config.max_events == 0 else str(self.config.max_events)
        print("============================================================")
        print(" Local Windows Security Log Collector - OOP v4 Suricata DNS + LLM")
        print("============================================================")
        print(f"[INFO] Output directory      : {self.writer.output_dir.resolve()}")
        print(f"[INFO] Sources               : {self.config.sources}")
        print(f"[INFO] Max events/source     : {max_events_text}")
        print(f"[INFO] Min risk score        : {self.config.min_risk_score}")
        print(f"[INFO] Case gap minutes      : {self.config.case_gap_minutes}")
        print(f"[INFO] Exclude last minutes  : {self.config.exclude_last_minutes}")
        if self.config.suricata_eve_json:
            suricata_max = "unlimited" if self.config.suricata_max_records == 0 else str(self.config.suricata_max_records)
            print(f"[INFO] Suricata EVE JSON    : {self.config.suricata_eve_json}")
            print(f"[INFO] Suricata max records : {suricata_max}")
            print(f"[INFO] Suricata alert DNS   : {self.config.suricata_include_alert_dns}")
        print(f"[INFO] LLM report enabled    : {self.config.enable_llm_report}")
        if self.config.enable_llm_report:
            print(f"[INFO] LLM provider/model    : {self.config.llm_provider}/{self.config.llm_model}")
        print(f"[INFO] Start time            : {start_time or '(not specified)'}")
        print(f"[INFO] End time              : {end_time or '(not specified)'}")
        print("")

    def print_result(self, normalized_events: List[NormalizedEvent], findings: List[NormalizedEvent], cases: List[SecurityCase]) -> None:
        print("")
        print("============================================================")
        print(" Result")
        print("============================================================")
        print(f"[OK] normalized_events.json : {len(normalized_events)} events")
        print(f"[OK] findings.json          : {len(findings)} events")
        print(f"[OK] case_summary.json      : {len(cases)} cases")
        print("[OK] llm_payload.json       : created")
        print("[OK] security_report.md     : created")
        if self.config.enable_llm_report and self.llm_report_created:
            print("[OK] llm_explained_report.md: created")
        elif self.config.enable_llm_report:
            print("[WARN] llm_explained_report.md: not created")
        if self.warnings:
            print(f"[WARN] warnings.json         : {len(self.warnings)} warnings")
        print("")
        print(f"[DONE] Output saved to: {self.writer.output_dir.resolve()}")
