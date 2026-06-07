from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from .text_utils import TextUtils

class PowerShellEventCollector:
    def __init__(self, timeout_seconds: int = 180):
        self.timeout_seconds = timeout_seconds

    def find_powershell(self) -> Optional[str]:
        for cmd in ["powershell.exe", "pwsh.exe", "powershell", "pwsh"]:
            path = shutil.which(cmd)
            if path:
                return path
        return None

    def build_command(
        self,
        log_name: str,
        max_events: int,
        start_time: Optional[str],
        end_time: Optional[str],
    ) -> str:
        start_line = ""
        end_line = ""

        if start_time:
            start_line = f"$filter['StartTime'] = [datetime]::Parse({json.dumps(start_time)})"

        if end_time:
            end_line = f"$filter['EndTime'] = [datetime]::Parse({json.dumps(end_time)})"

        if max_events == 0:
            get_event_line = "Get-WinEvent -FilterHashtable $filter -ErrorAction Stop |"
        else:
            get_event_line = f"Get-WinEvent -FilterHashtable $filter -MaxEvents {int(max_events)} -ErrorAction Stop |"

        return f"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$filter = @{{ LogName = {json.dumps(log_name)} }}
{start_line}
{end_line}

$events = @(
    {get_event_line}
    ForEach-Object {{
        [PSCustomObject]@{{
            TimeCreated = $_.TimeCreated.ToString("o")
            Id = $_.Id
            ProviderName = $_.ProviderName
            LevelDisplayName = $_.LevelDisplayName
            MachineName = $_.MachineName
            RecordId = $_.RecordId
            Message = $_.Message
            Xml = $_.ToXml()
        }}
    }}
)

$events | ConvertTo-Json -Depth 10 -Compress
"""

    def collect(
        self,
        log_name: str,
        max_events: int,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        ps = self.find_powershell()
        if not ps:
            return [], "PowerShell 실행 파일을 찾을 수 없습니다."

        ps_command = self.build_command(log_name, max_events, start_time, end_time)

        try:
            completed = subprocess.run(
                [ps, "-NoProfile", "-Command", ps_command],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            return [], f"로그 추출 시간 초과: {log_name}"
        except Exception as exc:
            return [], f"PowerShell 실행 실패: {log_name} / {exc}"

        if completed.returncode != 0:
            err = completed.stderr.strip() or completed.stdout.strip()
            err_lower = err.lower()

            no_event_patterns = [
                "no events were found that match the specified selection criteria",
                "nomatchingeventsfound",
            ]

            permission_patterns = [
                "unauthorized",
                "access is denied",
                "permission",
                "권한이 없는",
                "권한",
                "loginfounavailable",
                "loginfounavailable",
            ]

            if any(pattern in err_lower for pattern in no_event_patterns):
                return [], None

            if any(pattern in err_lower for pattern in permission_patterns):
                return [], (
                    f"권한 부족으로 로그를 읽을 수 없습니다: {log_name}. "
                    f"관리자 권한 PowerShell/터미널에서 다시 실행하세요. 원본 오류: {err}"
                )

            return [], f"로그 추출 실패: {log_name} / {err}"

        try:
            data = TextUtils.read_json_safely(completed.stdout)
        except Exception as exc:
            return [], f"JSON 파싱 실패: {log_name} / {exc}"

        if data is None:
            return [], None
        if isinstance(data, dict):
            return [data], None
        if isinstance(data, list):
            return data, None

        return [], f"예상하지 못한 JSON 구조: {log_name}"
