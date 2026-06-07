from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import asdict
from typing import Any, Dict, List, Optional, Tuple

from .analyzer_config import AnalyzerConfig
from .normalized_event import NormalizedEvent
from .result_writer import ResultWriter
from .security_case import SecurityCase
from .text_utils import TextUtils

class LLMExplainedReportGenerator:
    """
    llm_payload.json을 LLM API에 전달해 사람이 읽기 쉬운 설명형 보고서를 생성한다.

    기본 구현:
    - OpenAI Responses API 호환 REST 호출
    - 표준 라이브러리 urllib 사용
    - OPENAI_API_KEY 환경변수 사용
    - 로그 원문 전체가 아니라 llm_payload 요약본만 전송
    - 전송 전 간단한 민감정보 마스킹 적용
    """

    def __init__(self, config: AnalyzerConfig, writer: ResultWriter):
        self.config = config
        self.writer = writer

    def maybe_generate(
        self,
        llm_payload: Dict[str, Any],
        cases: List[SecurityCase],
        normalized_events: List[NormalizedEvent],
    ) -> Tuple[bool, Optional[str]]:
        if not self.config.enable_llm_report:
            return False, None

        if self.config.llm_provider.lower() != "openai":
            return False, f"지원하지 않는 LLM provider입니다: {self.config.llm_provider}"

        api_key = os.getenv(self.config.llm_api_key_env)
        if not api_key:
            return False, (
                f"환경변수 {self.config.llm_api_key_env}가 설정되지 않았습니다. "
                f"PowerShell 예: $env:{self.config.llm_api_key_env}='YOUR_API_KEY'"
            )

        try:
            prepared_payload = self.prepare_payload_for_llm(
                llm_payload=llm_payload,
                cases=cases,
                normalized_events=normalized_events,
            )

            self.writer.write_json("llm_report_input_sanitized.json", prepared_payload)

            prompt = self.build_prompt(prepared_payload)
            report = self.call_openai_responses_api(api_key=api_key, prompt=prompt)

            self.writer.write_text("llm_explained_report.md", report)
            return True, None

        except Exception as exc:
            error_data = {
                "error": str(exc),
                "hint": "API 키, 네트워크, 모델명, base_url, 입력 크기 제한을 확인하세요.",
            }
            self.writer.write_json("llm_report_error.json", error_data)
            return False, str(exc)

    def prepare_payload_for_llm(
        self,
        llm_payload: Dict[str, Any],
        cases: List[SecurityCase],
        normalized_events: List[NormalizedEvent],
    ) -> Dict[str, Any]:
        statistics = llm_payload.get("statistics", {})

        prepared_cases = []
        for case in cases[: self.config.llm_max_cases]:
            c = asdict(case)
            c["evidence"] = c.get("evidence", [])[:5]
            for ev in c["evidence"]:
                if "message_excerpt" in ev:
                    ev["message_excerpt"] = TextUtils.truncate_text(str(ev["message_excerpt"]), 500)
            prepared_cases.append(c)

        prepared = {
            "metadata": {
                "generated_at": TextUtils.now_iso(),
                "collector_version": "oop_v4_suricata_dns_llm",
                "purpose": "explain_local_windows_security_log_analysis",
                "important_note": (
                    "This is a summarized and sanitized security log payload. "
                    "The model must not assume compromise without evidence."
                ),
            },
            "statistics": statistics,
            "case_count": len(cases),
            "high_priority_cases": prepared_cases,
            "analysis_scope": {
                "total_normalized_events": len(normalized_events),
                "min_risk_score": self.config.min_risk_score,
                "sources": self.config.sources,
                "max_events": self.config.max_events,
                "since_hours": self.config.since_hours,
                "start_time": self.config.start_time,
                "end_time": self.config.end_time,
                "exclude_last_minutes": self.config.exclude_last_minutes,
            },
        }

        sanitized = self.sanitize_for_external_llm(prepared)
        return self.fit_to_input_limit(sanitized)

    def sanitize_for_external_llm(self, data: Any) -> Any:
        if isinstance(data, dict):
            return {k: self.sanitize_for_external_llm(v) for k, v in data.items()}
        if isinstance(data, list):
            return [self.sanitize_for_external_llm(v) for v in data]
        if isinstance(data, str):
            return self.redact_text(data)
        return data

    def redact_text(self, text: str) -> str:
        text = text or ""

        # Windows 사용자 경로 마스킹
        text = re.sub(r"C:\\\\Users\\\\[^\\\\\\s]+", r"C:\\Users\\<USER>", text, flags=re.IGNORECASE)
        text = re.sub(r"C:\\Users\\[^\\\s]+", r"C:\\Users\\<USER>", text, flags=re.IGNORECASE)

        # 이메일/IP/GUID 간단 마스킹
        text = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "<EMAIL>", text)
        text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<IP>", text)
        text = re.sub(r"\{[0-9a-fA-F-]{20,}\}", "{<GUID>}", text)

        return text

    def fit_to_input_limit(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        max_chars = self.config.llm_max_input_chars

        def length(obj: Any) -> int:
            return len(json.dumps(obj, ensure_ascii=False))

        if length(payload) <= max_chars:
            return payload

        # 1차 축소: evidence 2개, 메시지 250자로 제한
        for case in payload.get("high_priority_cases", []):
            case["evidence"] = case.get("evidence", [])[:2]
            for ev in case["evidence"]:
                if "message_excerpt" in ev:
                    ev["message_excerpt"] = TextUtils.truncate_text(str(ev["message_excerpt"]), 250)

        if length(payload) <= max_chars:
            return payload

        # 2차 축소: case 5개만 유지
        payload["high_priority_cases"] = payload.get("high_priority_cases", [])[:5]
        payload["truncation_note"] = (
            "Input was reduced because it exceeded llm_max_input_chars. "
            "Only top 5 cases and limited evidence were included."
        )
        return payload

    def build_prompt(self, prepared_payload: Dict[str, Any]) -> str:
        payload_text = json.dumps(prepared_payload, ensure_ascii=False, indent=2)

        return f"""
다음은 Windows 로컬 보안 로그 분석기의 요약 payload입니다.
사용자는 보안 전문가가 아니어도 이해할 수 있는 설명형 보고서를 원합니다.

보고서 작성 원칙:
- 침해가 확정되지 않았으면 절대 확정적으로 말하지 마세요.
- 현재 룰 기준, 현재 수집 범위 기준이라는 한계를 명시하세요.
- findings/cases가 0건이면 "고위험 이벤트 없음"과 "완전 안전은 아님"을 함께 설명하세요.
- case가 있으면 위험도가 높은 순서대로 설명하세요.
- 각 case마다 근거, 오탐 가능성, 추가 확인 방법, 권장 조치를 분리하세요.
- 명령줄, 부모 프로세스, 사용자, Event ID, 카테고리, reason을 근거로 사용하세요.
- 한국어 Markdown 형식으로 작성하세요.
- 보고서 말미에 "한계 및 추가 확인 필요사항"을 포함하세요.

출력 형식:
# LLM 설명형 보안 로그 분석 보고서

## 1. 전체 요약
## 2. 탐지 결과 해석
## 3. 주요 사건 상세
## 4. 오탐 가능성 평가
## 5. 권장 대응
## 6. 한계 및 추가 확인 필요사항

분석 payload:
```json
{payload_text}
```
""".strip()

    def call_openai_responses_api(self, api_key: str, prompt: str) -> str:
        body = {
            "model": self.config.llm_model,
            "input": [
                {
                    "role": "system",
                    "content": "You are a careful cybersecurity analyst. Write clear Korean incident explanation reports based only on provided evidence.",
                },
                {
                    "role": "user",
                    "content": prompt,
                },
            ],
            "max_output_tokens": self.config.llm_max_output_tokens,
        }

        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(
            self.config.llm_base_url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(request, timeout=self.config.llm_timeout) as response:
                raw = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"OpenAI API HTTPError {exc.code}: {err_body}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"OpenAI API 연결 실패: {exc}") from exc

        response_json = json.loads(raw)
        text = self.extract_output_text(response_json)
        if not text.strip():
            raise RuntimeError(f"LLM 응답에서 텍스트를 추출하지 못했습니다. 응답 키: {list(response_json.keys())}")

        return text

    def extract_output_text(self, response_json: Dict[str, Any]) -> str:
        if isinstance(response_json.get("output_text"), str):
            return response_json["output_text"]

        parts: List[str] = []

        for item in response_json.get("output", []):
            if not isinstance(item, dict):
                continue

            content = item.get("content", [])
            if isinstance(content, str):
                parts.append(content)
                continue

            if isinstance(content, list):
                for content_item in content:
                    if not isinstance(content_item, dict):
                        continue
                    if isinstance(content_item.get("text"), str):
                        parts.append(content_item["text"])
                    elif isinstance(content_item.get("content"), str):
                        parts.append(content_item["content"])

        return "\n".join(parts).strip()
