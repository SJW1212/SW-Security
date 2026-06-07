from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .text_utils import TextUtils

class SuricataEveDnsCollector:
    """
    Suricata EVE JSON 파일에서 DNS 이벤트를 수집한다.

    지원 입력:
    - event_type == "dns"
    - --suricata-include-alert-dns 사용 시 event_type == "alert" 이면서 dns 객체가 있는 이벤트

    EVE JSON은 일반적으로 한 줄에 JSON 객체 하나가 기록되는 NDJSON 형식이다.
    """

    def collect(
        self,
        eve_json_path: str,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        max_records: int = 0,
        include_alert_dns: bool = False,
    ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        path = Path(eve_json_path)

        if not path.exists():
            return [], f"Suricata EVE JSON 파일을 찾을 수 없습니다: {path}"

        start_dt = TextUtils.parse_datetime(start_time) if start_time else None
        end_dt = TextUtils.parse_datetime(end_time) if end_time else None

        events: List[Dict[str, Any]] = []
        parse_errors = 0

        try:
            with path.open("r", encoding="utf-8", errors="replace") as f:
                for line_no, line in enumerate(f, start=1):
                    line = line.strip()
                    if not line:
                        continue

                    try:
                        raw = json.loads(line)
                    except json.JSONDecodeError:
                        parse_errors += 1
                        continue

                    event_type = str(raw.get("event_type", "")).lower()
                    has_dns = isinstance(raw.get("dns"), dict)

                    if event_type != "dns":
                        if not (include_alert_dns and event_type == "alert" and has_dns):
                            continue

                    if start_dt or end_dt:
                        ts = raw.get("timestamp")
                        event_dt = TextUtils.parse_datetime(str(ts or ""))
                        if start_dt and event_dt < start_dt:
                            continue
                        if end_dt and event_dt > end_dt:
                            continue

                    events.append(raw)

                    if max_records > 0 and len(events) >= max_records:
                        break

        except Exception as exc:
            return events, f"Suricata EVE JSON 읽기 실패: {path} / {exc}"

        if parse_errors:
            return events, f"Suricata EVE JSON 일부 라인 파싱 실패: {parse_errors} lines"

        return events, None
