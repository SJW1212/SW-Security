from __future__ import annotations

import argparse

from .analyzer_config import AnalyzerConfig

class CLI:
    @staticmethod
    def parse_args() -> AnalyzerConfig:
        parser = argparse.ArgumentParser(description="Windows 로컬 보안 로그 수집/분석 OOP v4 Suricata DNS + LLM")

        parser.add_argument("--max-events", type=int, default=1000, help="각 로그 소스별 최대 수집 이벤트 수. 0이면 개수 제한 없음. 기본값: 1000")
        parser.add_argument("--output", type=str, default="security_output_oop_v4_suricata_dns_llm", help="결과 저장 폴더")
        parser.add_argument("--sources", type=str, default="all", help="수집 소스. all 또는 security,defender,sysmon")
        parser.add_argument("--min-risk-score", type=int, default=7, help="case 생성에 사용할 최소 위험 점수. 기본값: 7")
        parser.add_argument("--case-gap-minutes", type=int, default=10, help="같은 case로 묶을 최대 시간 간격. 기본값: 10분")
        parser.add_argument("--llm-max-cases", type=int, default=20, help="LLM payload에 포함할 최대 case 수")
        parser.add_argument("--since-hours", type=int, default=None, help="최근 N시간 이벤트만 수집")
        parser.add_argument("--start-time", type=str, default=None, help='수집 시작 시각. 예: "2026-05-25 00:00:00"')
        parser.add_argument("--end-time", type=str, default=None, help='수집 종료 시각. 예: "2026-06-01 23:59:59"')
        parser.add_argument("--exclude-last-minutes", type=int, default=0, help="현재 시점 직전 N분 제외. 수집기 자기 이벤트 회피용")

        parser.add_argument("--suricata-eve-json", type=str, default=None, help="Suricata eve.json 경로. 지정하면 DNS 이벤트를 추가 수집")
        parser.add_argument("--suricata-max-records", type=int, default=0, help="Suricata DNS 최대 수집 건수. 0이면 제한 없음")
        parser.add_argument("--suricata-include-alert-dns", action="store_true", help="event_type=alert 중 dns 객체가 있는 이벤트도 포함")

        parser.add_argument("--enable-llm-report", action="store_true", help="LLM API를 호출해 llm_explained_report.md 생성")
        parser.add_argument("--llm-provider", type=str, default="openai", help="LLM provider. 현재 openai 지원")
        parser.add_argument("--llm-model", type=str, default="gpt-5.4-mini", help="사용할 LLM 모델명")
        parser.add_argument("--llm-api-key-env", type=str, default="OPENAI_API_KEY", help="API 키를 읽을 환경변수명")
        parser.add_argument("--llm-base-url", type=str, default="https://api.openai.com/v1/responses", help="OpenAI Responses API endpoint")
        parser.add_argument("--llm-timeout", type=int, default=120, help="LLM API timeout seconds")
        parser.add_argument("--llm-max-input-chars", type=int, default=60000, help="LLM으로 보낼 sanitized payload 최대 문자 수")
        parser.add_argument("--llm-max-output-tokens", type=int, default=2500, help="LLM 보고서 최대 출력 토큰 수")

        args = parser.parse_args()

        config = AnalyzerConfig(
            max_events=args.max_events,
            output=args.output,
            sources=args.sources,
            min_risk_score=args.min_risk_score,
            case_gap_minutes=args.case_gap_minutes,
            llm_max_cases=args.llm_max_cases,
            since_hours=args.since_hours,
            start_time=args.start_time,
            end_time=args.end_time,
            exclude_last_minutes=args.exclude_last_minutes,
            suricata_eve_json=args.suricata_eve_json,
            suricata_max_records=args.suricata_max_records,
            suricata_include_alert_dns=args.suricata_include_alert_dns,
            enable_llm_report=args.enable_llm_report,
            llm_provider=args.llm_provider,
            llm_model=args.llm_model,
            llm_api_key_env=args.llm_api_key_env,
            llm_base_url=args.llm_base_url,
            llm_timeout=args.llm_timeout,
            llm_max_input_chars=args.llm_max_input_chars,
            llm_max_output_tokens=args.llm_max_output_tokens,
        )

        CLI.validate_config(config)
        return config

    @staticmethod
    def validate_config(config: AnalyzerConfig) -> None:
        if config.max_events < 0:
            raise ValueError("--max-events는 0 이상이어야 합니다. 0은 개수 제한 없음을 의미합니다.")

        if not 1 <= config.min_risk_score <= 10:
            raise ValueError("--min-risk-score는 1~10 사이여야 합니다.")

        if config.case_gap_minutes <= 0:
            raise ValueError("--case-gap-minutes는 1 이상이어야 합니다.")

        if config.llm_max_cases <= 0:
            raise ValueError("--llm-max-cases는 1 이상이어야 합니다.")

        if config.since_hours is not None and config.since_hours <= 0:
            raise ValueError("--since-hours는 1 이상이어야 합니다.")

        if config.exclude_last_minutes < 0:
            raise ValueError("--exclude-last-minutes는 0 이상이어야 합니다.")

        if config.since_hours is not None and config.start_time:
            raise ValueError("--since-hours와 --start-time은 동시에 사용할 수 없습니다.")

        if config.suricata_max_records < 0:
            raise ValueError("--suricata-max-records는 0 이상이어야 합니다. 0은 개수 제한 없음을 의미합니다.")

        if config.enable_llm_report:
            if config.llm_timeout <= 0:
                raise ValueError("--llm-timeout은 1 이상이어야 합니다.")
            if config.llm_max_input_chars < 1000:
                raise ValueError("--llm-max-input-chars는 1000 이상을 권장합니다.")
            if config.llm_max_output_tokens <= 0:
                raise ValueError("--llm-max-output-tokens는 1 이상이어야 합니다.")
