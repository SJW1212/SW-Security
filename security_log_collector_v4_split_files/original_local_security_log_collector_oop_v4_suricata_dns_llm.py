from __future__ import annotations

"""
local_security_log_collector_oop_v4_suricata_dns_llm.py

Windows 로컬 보안 로그 수집/분석 OOP 고도화 버전

주요 개선:
1. --max-events 0 지원: 일정 기간 내 전체 이벤트 수집
2. --exclude-last-minutes 지원: 수집기 실행 직전 N분 제외
3. 수집기 자기 이벤트 collector_self_event 하향 처리
4. Windows 예약 작업 기반 정상 rundll32 이벤트 benign_windows_scheduled_task 하향 처리
5. Sysmon 기본 위험 점수 하향: 이벤트 자체보다 조건 조합 중심 탐지
6. rundll32/regsvr32/mshta/powershell 등 LOLBin 탐지 조건 강화
7. 보고서에 오탐 하향 처리 통계 및 카테고리 분포 표시
8. Security/Defender/Sysmon 로그의 No events found를 정상 빈 결과로 처리

실행 예:
python local_security_log_collector_oop_v4_suricata_dns_llm.py --sources all --since-hours 168 --max-events 0 --min-risk-score 7 --output security_output_oop_v4_suricata_dns_llm_full

주의:
- Security 로그는 관리자 권한 PowerShell/터미널에서 실행해야 수집 가능할 수 있음
- Sysmon 로그는 Sysmon 설치 및 설정이 되어 있어야 수집 가능
- 이 코드는 방어 목적의 로컬 로그 분석 도구이며, 탐지 결과는 최종 판정이 아니라 우선 확인 대상임
"""

import argparse
import ctypes
import json
import math
import os
import urllib.error
import urllib.request
import platform
import re
import shutil
import subprocess
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


# ============================================================
# 1. 데이터 모델
# ============================================================

@dataclass(frozen=True)
class LogSource:
    key: str
    source_name: str
    log_name: str
    description: str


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


@dataclass
class NormalizedEvent:
    event_uid: str
    source_name: str
    log_name: str
    record_id: str
    time_created: str
    event_id: int
    provider_name: str
    level: str
    machine_name: str
    message: str

    category: str
    risk_score: int
    risk_level: str
    reasons: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)

    event_data: Dict[str, Any] = field(default_factory=dict)
    extracted: Dict[str, Any] = field(default_factory=dict)
    correlation_key: str = ""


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


# ============================================================
# 2. 룰/설정
# ============================================================

class SecurityRules:
    LOG_SOURCES: Dict[str, LogSource] = {
        "security": LogSource(
            key="security",
            source_name="windows_security",
            log_name="Security",
            description="Windows 기본 보안 이벤트 로그",
        ),
        "defender": LogSource(
            key="defender",
            source_name="defender",
            log_name="Microsoft-Windows-Windows Defender/Operational",
            description="Microsoft Defender 보안 이벤트 로그",
        ),
        "sysmon": LogSource(
            key="sysmon",
            source_name="sysmon",
            log_name="Microsoft-Windows-Sysmon/Operational",
            description="Microsoft Sysmon 행위 기반 이벤트 로그",
        ),
    }

    # 명확히 위험도가 높은 명령 패턴
    HIGH_RISK_COMMAND_KEYWORDS = [
        "encodedcommand",
        "-encodedcommand",
        "frombase64string",
        "downloadstring",
        "invoke-expression",
        " iex ",
        "iwr ",
        "invoke-webrequest",
        "certutil -urlcache",
        "certutil.exe -urlcache",
        "bitsadmin /transfer",
        "add-mppreference",
        "set-mppreference",
        "disableantispyware",
        "net localgroup administrators",
        "net user ",
    ]

    # 정상 사용도 가능하지만 조건 조합 시 위험해지는 LOLBin/스크립트 실행기
    LOLBIN_KEYWORDS = [
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "wmic.exe",
        "schtasks.exe",
    ]

    SUSPICIOUS_PARENT_KEYWORDS = [
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "teams.exe",
    ]

    SUSPICIOUS_PATH_KEYWORDS = [
        "\\appdata\\local\\temp\\",
        "\\appdata\\roaming\\",
        "\\windows\\temp\\",
        "\\users\\public\\",
        "\\downloads\\",
        "\\programdata\\",
    ]

    SUSPICIOUS_EXTENSIONS = [
        ".ps1",
        ".vbs",
        ".js",
        ".jse",
        ".hta",
        ".scr",
        ".bat",
        ".cmd",
        ".dll",
    ]

    SUSPICIOUS_DNS_KEYWORDS = [
        "pastebin",
        "ngrok",
        "duckdns",
        "no-ip",
        "ddns",
        "discordapp",
        "discord.com/api/webhooks",
        "telegram",
        "raw.githubusercontent",
        "gist.githubusercontent",
    ]

    SUSPICIOUS_PORTS = {
        "21", "22", "23", "135", "139", "445", "3389", "4444", "5555", "5985", "5986", "8080", "8443"
    }

    SECURITY_EVENT_ID_RULES = {
        4624: ("login_success", 1, "Windows 로그인 성공 이벤트"),
        4625: ("login_failed", 4, "Windows 로그인 실패 이벤트"),
        4634: ("logout", 1, "Windows 로그오프 이벤트"),
        4648: ("explicit_credential_logon", 5, "명시적 자격 증명 사용 로그인"),
        4672: ("special_privilege_logon", 3, "관리자 또는 특수 권한 로그인"),
        4688: ("process_creation", 2, "프로세스 생성 이벤트"),
        4720: ("account_created", 8, "사용자 계정 생성"),
        4722: ("account_enabled", 6, "사용자 계정 활성화"),
        4726: ("account_deleted", 8, "사용자 계정 삭제"),
        4732: ("group_member_added", 8, "로컬 그룹에 구성원 추가"),
        4738: ("account_changed", 5, "사용자 계정 속성 변경"),
        4740: ("account_locked", 5, "계정 잠금"),
        1102: ("audit_log_cleared", 10, "보안 감사 로그 삭제"),
    }

    DEFENDER_EVENT_ID_RULES = {
        1000: ("defender_scan_started", 1, "Defender 검사 시작"),
        1001: ("defender_scan_finished", 1, "Defender 검사 완료"),
        1006: ("malware_detected", 9, "Defender 악성 또는 원치 않는 소프트웨어 탐지"),
        1015: ("defender_suspicious_behavior", 7, "Defender 의심 행위 감지 가능성"),
        1116: ("malware_detected", 9, "Defender 악성코드 탐지"),
        1117: ("malware_action_taken", 7, "Defender 조치 수행"),
        1118: ("malware_action_failed_or_uncertain", 8, "Defender 조치 실패 또는 불확실"),
        1119: ("malware_action_status", 6, "Defender 조치 상태 이벤트"),
    }

    # Sysmon은 정상 이벤트가 많으므로 기본 점수는 낮게 두고 조건 조합으로 상승
    SYSMON_EVENT_ID_RULES = {
        1: ("process_creation", 2, "Sysmon 프로세스 생성"),
        3: ("network_connection", 2, "Sysmon 네트워크 연결"),
        7: ("image_loaded", 1, "Sysmon 이미지/DLL 로드"),
        10: ("process_access", 2, "Sysmon 프로세스 접근"),
        11: ("file_created", 2, "Sysmon 파일 생성"),
        13: ("registry_value_set", 2, "Sysmon 레지스트리 값 설정"),
        22: ("dns_query", 2, "Sysmon DNS 질의"),
        23: ("file_deleted", 2, "Sysmon 파일 삭제"),
    }

    MITRE_BY_CATEGORY = {
        "suspicious_command_execution": ["T1059 Command and Scripting Interpreter"],
        "possible_credential_access": ["T1003 OS Credential Dumping"],
        "possible_persistence_registry": ["T1060 Registry Run Keys / Startup Folder"],
        "suspicious_dns_query": ["T1071 Application Layer Protocol", "T1105 Ingress Tool Transfer"],
        "suspicious_network_connection": ["T1071 Application Layer Protocol"],
        "audit_log_cleared": ["T1070.001 Clear Windows Event Logs"],
        "account_created": ["T1136 Create Account"],
        "group_member_added": ["T1098 Account Manipulation"],
        "malware_detected": ["T1204 User Execution", "T1105 Ingress Tool Transfer"],
        "suricata_dns_alert": ["T1071.004 Application Layer Protocol: DNS"],
        "suricata_dns_query": ["T1071.004 Application Layer Protocol: DNS"],
        "possible_dga_or_dns_tunneling": ["T1071.004 Application Layer Protocol: DNS"],
        "possible_dns_tunneling": ["T1071.004 Application Layer Protocol: DNS"],
    }

    BENIGN_RUNDLL32_SCHEDULED_TASKS = [
        # 사용자 환경에서 확인된 정상 Windows scheduled rundll32 작업
        "windows.staterepositoryclient.dll,staterepositorydomaintenancetasks",
        "startupscan.dll,susruntask",
        "windows.storage.applicationdata.dll,cleanuptemporarystate",
    ]


# 중복 allowlist 정리
SecurityRules.BENIGN_RUNDLL32_SCHEDULED_TASKS = sorted(set(SecurityRules.BENIGN_RUNDLL32_SCHEDULED_TASKS))


# ============================================================
# 3. 공통 유틸
# ============================================================

class TextUtils:
    @staticmethod
    def now_iso() -> str:
        return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

    @staticmethod
    def parse_datetime(value: str) -> datetime:
        if not value:
            return datetime.min.replace(tzinfo=timezone.utc)

        value = str(value).strip()

        try:
            normalized_value = value.replace("Z", "+00:00")
            normalized_value = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", normalized_value)
            dt = datetime.fromisoformat(normalized_value)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            pass

        for fmt in [
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S",
            "%m/%d/%Y %H:%M:%S",
            "%Y. %m. %d. %H:%M:%S",
        ]:
            try:
                return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue

        return datetime.min.replace(tzinfo=timezone.utc)

    @staticmethod
    def risk_level_from_score(score: int) -> str:
        if score >= 9:
            return "CRITICAL"
        if score >= 7:
            return "HIGH"
        if score >= 4:
            return "MEDIUM"
        if score >= 2:
            return "LOW"
        return "INFO"

    @staticmethod
    def truncate_text(text: str, max_len: int = 1200) -> str:
        text = text or ""
        text = re.sub(r"\s+", " ", text).strip()
        if len(text) <= max_len:
            return text
        return text[:max_len] + "...[truncated]"

    @staticmethod
    def contains_any(text: str, keywords: Iterable[str]) -> List[str]:
        lower = (text or "").lower()
        return [kw for kw in keywords if kw.lower() in lower]

    @staticmethod
    def normalize_slashes(value: str) -> str:
        return (value or "").lower().replace("/", "\\")

    @staticmethod
    def normalize_path_like(value: str) -> str:
        return TextUtils.normalize_slashes(value).strip().strip('"')

    @staticmethod
    def first_non_empty(*values: Optional[str]) -> str:
        for value in values:
            if value is not None and str(value).strip():
                return str(value).strip()
        return ""

    @staticmethod
    def unique_sorted(values: Iterable[str]) -> List[str]:
        return sorted({v for v in values if v})

    @staticmethod
    def is_windows() -> bool:
        return platform.system().lower() == "windows"

    @staticmethod
    def is_admin_windows() -> bool:
        if not TextUtils.is_windows():
            return False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    @staticmethod
    def read_json_safely(text: str) -> Any:
        text = (text or "").strip()
        if not text:
            return []

        try:
            return json.loads(text)
        except json.JSONDecodeError:
            first_array = text.find("[")
            first_obj = text.find("{")
            candidates = [idx for idx in [first_array, first_obj] if idx != -1]
            if not candidates:
                raise
            return json.loads(text[min(candidates):])

    @staticmethod
    def get_field(data: Dict[str, Any], *names: str) -> str:
        for name in names:
            if name in data and str(data[name]).strip():
                return str(data[name]).strip()

        lower_map = {str(k).lower(): v for k, v in data.items()}
        for name in names:
            value = lower_map.get(name.lower())
            if value is not None and str(value).strip():
                return str(value).strip()

        return ""

    @staticmethod
    def extract_destination_port_from_message(message: str) -> Optional[str]:
        if not message:
            return None

        patterns = [
            r"DestinationPort:\s*(\d+)",
            r"Destination Port:\s*(\d+)",
            r"dest(?:ination)?[_\s-]*port[:=]\s*(\d+)",
        ]

        for pattern in patterns:
            m = re.search(pattern, message, flags=re.IGNORECASE)
            if m:
                return m.group(1)

        return None


# ============================================================
# 4. 저장 클래스
# ============================================================

class ResultWriter:
    def __init__(self, output_dir: Path):
        self.output_dir = output_dir

    @property
    def raw_dir(self) -> Path:
        return self.output_dir / "raw"

    def ensure_dirs(self) -> None:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.raw_dir.mkdir(parents=True, exist_ok=True)

    def write_json(self, relative_path: str, data: Any) -> None:
        path = self.output_dir / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def write_text(self, relative_path: str, text: str) -> None:
        path = self.output_dir / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def write_raw_events(self, source_name: str, raw_events: List[Dict[str, Any]]) -> None:
        path = self.raw_dir / f"{source_name}_raw.json"
        path.write_text(json.dumps(raw_events, ensure_ascii=False, indent=2), encoding="utf-8")


# ============================================================
# 5. PowerShell 이벤트 수집
# ============================================================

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


# ============================================================
# 6. XML 파서
# ============================================================

class EventXmlParser:
    def parse(self, xml_text: str) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        if not xml_text:
            return result

        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return result

        def local_name(tag: str) -> str:
            return tag.split("}", 1)[1] if "}" in tag else tag

        for elem in root.iter():
            name = local_name(elem.tag)

            if name == "Provider":
                provider_name = elem.attrib.get("Name", "")
                if provider_name:
                    result.setdefault("_System_ProviderName", provider_name)
            elif name == "EventRecordID" and elem.text:
                result.setdefault("_System_EventRecordID", elem.text)
            elif name == "Computer" and elem.text:
                result.setdefault("_System_Computer", elem.text)
            elif name == "Level" and elem.text:
                result.setdefault("_System_Level", elem.text)
            elif name == "TimeCreated":
                system_time = elem.attrib.get("SystemTime", "")
                if system_time:
                    result.setdefault("_System_TimeCreated", system_time)

        unnamed_index = 0
        for elem in root.iter():
            if local_name(elem.tag) != "Data":
                continue

            key = elem.attrib.get("Name")
            if not key:
                key = f"Data{unnamed_index}"
                unnamed_index += 1

            value = elem.text or ""

            if key in result:
                existing = result[key]
                if isinstance(existing, list):
                    existing.append(value)
                else:
                    result[key] = [existing, value]
            else:
                result[key] = value

        for elem in root.iter():
            name = local_name(elem.tag)
            if name in {"Event", "System", "EventData", "Data", "UserData"}:
                continue
            if list(elem):
                continue
            text = elem.text or ""
            if text.strip() and name not in result:
                result[name] = text.strip()

        return result


# ============================================================
# 7. 필드 추출
# ============================================================

class FieldExtractor:
    def extract(
        self,
        source_name: str,
        event_id: int,
        message: str,
        event_data: Dict[str, Any],
    ) -> Dict[str, Any]:
        extracted: Dict[str, Any] = {}

        extracted["user"] = TextUtils.first_non_empty(
            TextUtils.get_field(event_data, "User", "SubjectUserName", "TargetUserName", "AccountName"),
            "",
        )
        extracted["target_user"] = TextUtils.get_field(event_data, "TargetUserName", "MemberName", "AccountName")
        extracted["domain"] = TextUtils.get_field(event_data, "TargetDomainName", "SubjectDomainName", "Domain")
        extracted["logon_type"] = TextUtils.get_field(event_data, "LogonType")
        extracted["ip_address"] = TextUtils.get_field(event_data, "IpAddress", "SourceNetworkAddress", "ClientAddress")

        extracted["process_guid"] = TextUtils.get_field(event_data, "ProcessGuid")
        extracted["process_id"] = TextUtils.get_field(event_data, "ProcessId", "NewProcessId")
        extracted["image"] = TextUtils.get_field(event_data, "Image", "NewProcessName", "ProcessName")
        extracted["command_line"] = TextUtils.get_field(event_data, "CommandLine", "ProcessCommandLine")
        extracted["parent_image"] = TextUtils.get_field(event_data, "ParentImage", "ParentProcessName")
        extracted["parent_command_line"] = TextUtils.get_field(event_data, "ParentCommandLine")
        extracted["target_image"] = TextUtils.get_field(event_data, "TargetImage")
        extracted["source_image"] = TextUtils.get_field(event_data, "SourceImage")

        extracted["target_filename"] = TextUtils.get_field(event_data, "TargetFilename", "FileName")
        extracted["hashes"] = TextUtils.get_field(event_data, "Hashes", "Hash")

        extracted["source_ip"] = TextUtils.get_field(event_data, "SourceIp", "SourceAddress")
        extracted["source_port"] = TextUtils.get_field(event_data, "SourcePort")
        extracted["destination_ip"] = TextUtils.get_field(event_data, "DestinationIp", "DestAddress")
        extracted["destination_hostname"] = TextUtils.get_field(event_data, "DestinationHostname", "DestinationHostName")
        extracted["destination_port"] = TextUtils.first_non_empty(
            TextUtils.get_field(event_data, "DestinationPort", "DestPort"),
            TextUtils.extract_destination_port_from_message(message),
        )

        extracted["query_name"] = TextUtils.get_field(event_data, "QueryName", "Query", "Name")

        extracted["target_object"] = TextUtils.get_field(event_data, "TargetObject", "ObjectName")
        extracted["details"] = TextUtils.get_field(event_data, "Details")

        extracted["threat_name"] = TextUtils.get_field(event_data, "Threat Name", "ThreatName", "Threat")
        extracted["path"] = TextUtils.get_field(event_data, "Path", "Resources", "Resource")

        return {k: v for k, v in extracted.items() if v not in ("", None, [], {})}


# ============================================================
# 8. 위험도 분류
# ============================================================

class RiskClassifier:
    def __init__(self, rules: type[SecurityRules] = SecurityRules):
        self.rules = rules

    def base_rule_for_event(self, source_name: str, event_id: int) -> Tuple[str, int, str]:
        if source_name == "windows_security":
            return self.rules.SECURITY_EVENT_ID_RULES.get(event_id, ("windows_security_event", 1, "일반 Windows Security 이벤트"))
        if source_name == "defender":
            return self.rules.DEFENDER_EVENT_ID_RULES.get(event_id, ("defender_event", 1, "일반 Defender 이벤트"))
        if source_name == "sysmon":
            return self.rules.SYSMON_EVENT_ID_RULES.get(event_id, ("sysmon_event", 1, "일반 Sysmon 이벤트"))
        return "unknown", 1, "알 수 없는 로그 소스"

    def is_collector_self_event(self, extracted: Dict[str, Any], message: str) -> bool:
        image = TextUtils.normalize_slashes(str(extracted.get("image", "")))
        parent_image = TextUtils.normalize_slashes(str(extracted.get("parent_image", "")))
        command_line = TextUtils.normalize_slashes(str(extracted.get("command_line", "")))
        parent_command_line = TextUtils.normalize_slashes(str(extracted.get("parent_command_line", "")))
        text = " ".join([image, parent_image, command_line, parent_command_line, message.lower()])

        collector_markers = [
            "local_security_log_collector_oop.py",
            "local_security_log_collector_oop_v4_suricata_dns_llm.py",
            "local_security_log_collector.py",
            "get-winevent",
            "convertto-json",
            "security_output_oop",
            "microsoft-windows-sysmon\\operational",
            "microsoft-windows-windows defender\\operational",
            "$filter = @{ logname",
        ]

        python_parent = (
            "python.exe" in parent_image
            or "python311" in parent_image
            or "python312" in parent_image
            or "python313" in parent_image
            or "python.exe" in parent_command_line
        )

        powershell_child = (
            "powershell.exe" in image
            or "pwsh.exe" in image
            or "powershell" in command_line
            or "pwsh" in command_line
        )

        marker_hit = any(marker in text for marker in collector_markers)
        return marker_hit and python_parent and powershell_child

    def is_benign_rundll32_scheduled_task(self, extracted: Dict[str, Any]) -> bool:
        image = TextUtils.normalize_slashes(str(extracted.get("image", "")))
        parent_image = TextUtils.normalize_slashes(str(extracted.get("parent_image", "")))
        command_line = TextUtils.normalize_slashes(str(extracted.get("command_line", "")))
        parent_command_line = TextUtils.normalize_slashes(str(extracted.get("parent_command_line", "")))

        is_system_rundll32 = image.endswith("\\windows\\system32\\rundll32.exe")
        is_schedule_parent = (
            parent_image.endswith("\\windows\\system32\\svchost.exe")
            and "-s schedule" in parent_command_line
        )

        allowlisted_task = any(
            pattern in command_line for pattern in self.rules.BENIGN_RUNDLL32_SCHEDULED_TASKS
        )

        return is_system_rundll32 and is_schedule_parent and allowlisted_task

    def classify(
        self,
        source_name: str,
        event_id: int,
        message: str,
        event_data: Dict[str, Any],
        extracted: Dict[str, Any],
    ) -> Tuple[str, int, List[str], List[str]]:
        reasons: List[str] = []

        category, risk_score, reason = self.base_rule_for_event(source_name, event_id)
        reasons.append(reason)

        # 1. 오탐 하향 처리: 수집기 자체 이벤트
        if self.is_collector_self_event(extracted, message):
            return (
                "collector_self_event",
                1,
                ["로그 수집기 자체 PowerShell/Get-WinEvent 실행 이벤트로 판단되어 위험도 하향"],
                [],
            )

        # 2. 오탐 하향 처리: Windows 예약 작업 rundll32
        if self.is_benign_rundll32_scheduled_task(extracted):
            return (
                "benign_windows_scheduled_task",
                1,
                ["Windows 작업 스케줄러가 실행한 정상 rundll32 유지관리 작업으로 판단되어 위험도 하향"],
                [],
            )

        command_line = str(extracted.get("command_line", ""))
        image = str(extracted.get("image", ""))
        parent_image = str(extracted.get("parent_image", ""))
        parent_command_line = str(extracted.get("parent_command_line", ""))
        target_image = str(extracted.get("target_image", ""))
        source_image = str(extracted.get("source_image", ""))

        combined_process_text = " ".join(
            [command_line, image, parent_image, parent_command_line, target_image, source_image, message]
        ).lower()

        image_lower = TextUtils.normalize_slashes(image)
        parent_lower = TextUtils.normalize_slashes(parent_image)

        high_risk_hits = TextUtils.contains_any(combined_process_text, self.rules.HIGH_RISK_COMMAND_KEYWORDS)
        if high_risk_hits:
            risk_score = max(risk_score, 8)
            category = "suspicious_command_execution"
            reasons.append(f"고위험 명령어 패턴 발견: {', '.join(high_risk_hits[:6])}")

        parent_hits = TextUtils.contains_any(parent_lower, self.rules.SUSPICIOUS_PARENT_KEYWORDS)
        lolbin_hits = TextUtils.contains_any(image_lower + " " + command_line.lower(), self.rules.LOLBIN_KEYWORDS)

        if parent_hits and lolbin_hits:
            risk_score = max(risk_score, 8)
            category = "suspicious_command_execution"
            reasons.append(f"의심 부모 프로세스({', '.join(parent_hits[:3])})에서 LOLBin/스크립트 실행기 실행: {', '.join(lolbin_hits[:4])}")

        file_context = TextUtils.normalize_slashes(
            " ".join(
                [
                    str(extracted.get("target_filename", "")),
                    str(extracted.get("path", "")),
                    image,
                    command_line,
                    message,
                ]
            )
        )

        path_hits = TextUtils.contains_any(file_context, self.rules.SUSPICIOUS_PATH_KEYWORDS)
        ext_hits = TextUtils.contains_any(file_context, self.rules.SUSPICIOUS_EXTENSIONS)

        # 확장자 단독이 아니라 의심 경로와 함께 있을 때만 위험도 상승
        if path_hits and ext_hits and event_id in {1, 11, 23, 4688}:
            risk_score = max(risk_score, 6)
            reasons.append(f"의심 경로+스크립트/실행 파일 조합 발견: path={', '.join(path_hits[:3])}, ext={', '.join(ext_hits[:5])}")

        # rundll32/regsvr32는 정상 사용도 많으므로 비정상 경로/부모와 조합될 때만 고위험
        if ("rundll32.exe" in image_lower or "regsvr32.exe" in image_lower) and (path_hits or parent_hits):
            risk_score = max(risk_score, 8)
            category = "suspicious_command_execution"
            reasons.append("rundll32/regsvr32가 의심 경로 또는 의심 부모 프로세스 조건과 함께 실행됨")

        query_name = str(extracted.get("query_name", ""))
        dns_context = " ".join([query_name, message]).lower()
        dns_hits = TextUtils.contains_any(dns_context, self.rules.SUSPICIOUS_DNS_KEYWORDS)
        if dns_hits:
            risk_score = max(risk_score, 6)
            category = "suspicious_dns_query"
            reasons.append(f"의심 DNS/도메인 키워드 발견: {', '.join(dns_hits[:6])}")

        destination_port = str(extracted.get("destination_port", "")).strip()
        if destination_port and destination_port in self.rules.SUSPICIOUS_PORTS:
            risk_score = max(risk_score, 5)
            if category == "network_connection":
                category = "suspicious_network_connection"
            reasons.append(f"주의 포트 연결: {destination_port}")

        logon_type = str(extracted.get("logon_type", "")).strip()
        if source_name == "windows_security" and event_id == 4624 and logon_type == "10":
            risk_score = max(risk_score, 4)
            category = "remote_interactive_logon"
            reasons.append("RDP 원격 대화형 로그인 성공(LogonType 10)")

        if source_name == "windows_security" and event_id == 4625 and logon_type in {"3", "10"}:
            risk_score = max(risk_score, 5)
            reasons.append(f"원격/네트워크 계열 로그인 실패(LogonType {logon_type})")

        lsass_context = " ".join([target_image, source_image, message]).lower()
        if event_id == 10 and "lsass.exe" in lsass_context:
            risk_score = max(risk_score, 9)
            category = "possible_credential_access"
            reasons.append("lsass.exe 프로세스 접근 흔적")

        target_object = str(extracted.get("target_object", ""))
        registry_context = TextUtils.normalize_slashes(
            " ".join([target_object, str(extracted.get("details", "")), message])
        )

        if event_id == 13 and (
            "\\currentversion\\run" in registry_context
            or "\\currentversion\\runonce" in registry_context
            or "\\runonce" in registry_context
        ):
            risk_score = max(risk_score, 8)
            category = "possible_persistence_registry"
            reasons.append("자동 실행 레지스트리 키 변경 가능성")

        if source_name == "windows_security" and event_id == 1102:
            risk_score = 10
            category = "audit_log_cleared"
            reasons.append("감사 로그 삭제는 침해 은폐 행위일 수 있음")

        threat_name = str(extracted.get("threat_name", ""))
        defender_path = str(extracted.get("path", ""))

        if source_name == "defender" and threat_name:
            reasons.append(f"Defender 탐지명: {threat_name}")

        if source_name == "defender" and defender_path:
            reasons.append(f"Defender 관련 경로: {TextUtils.truncate_text(defender_path, 200)}")

        risk_score = min(max(risk_score, 1), 10)
        mitre = self.rules.MITRE_BY_CATEGORY.get(category, [])

        return category, risk_score, reasons, mitre



# ============================================================
# 9. Suricata EVE JSON DNS 로그 수집/정규화
# ============================================================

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


class SuricataDnsNormalizer:
    def __init__(self, rules: type[SecurityRules] = SecurityRules):
        self.rules = rules

    def normalize(self, raw: Dict[str, Any], log_name: str) -> NormalizedEvent:
        extracted = self.extract_fields(raw)
        category, risk_score, reasons, mitre = self.classify(raw, extracted)

        timestamp = str(raw.get("timestamp") or TextUtils.now_iso())
        event_type = str(raw.get("event_type") or "dns")
        level = self.build_level(raw, risk_score)

        message = self.build_message(raw, extracted, reasons)

        event = NormalizedEvent(
            event_uid=str(uuid.uuid4()),
            source_name="suricata_dns",
            log_name=log_name,
            record_id=str(raw.get("flow_id") or raw.get("tx_id") or raw.get("pcap_cnt") or ""),
            time_created=timestamp,
            event_id=910022 if event_type == "dns" else 910001,
            provider_name="Suricata EVE JSON",
            level=level,
            machine_name=str(raw.get("host") or raw.get("sensor_name") or "suricata_sensor"),
            message=TextUtils.truncate_text(message, 1800),
            category=category,
            risk_score=risk_score,
            risk_level=TextUtils.risk_level_from_score(risk_score),
            reasons=reasons,
            mitre_techniques=mitre,
            event_data=raw,
            extracted=extracted,
            correlation_key="",
        )

        event.correlation_key = self.build_correlation_key(event)
        return event

    def extract_fields(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        dns = raw.get("dns") if isinstance(raw.get("dns"), dict) else {}

        rrname = self.first_dns_value(dns, ["rrname", "query", "name"], nested_keys=["queries", "answers"], nested_field="rrname")
        rrtype = self.first_dns_value(dns, ["rrtype", "type"], nested_keys=["queries", "answers"], nested_field="rrtype")
        rcode = self.first_dns_value(dns, ["rcode", "rcode_name"], nested_keys=["answers"], nested_field="rcode")

        answers = self.extract_answers(dns)

        alert = raw.get("alert") if isinstance(raw.get("alert"), dict) else {}

        extracted = {
            "event_type": raw.get("event_type"),
            "timestamp": raw.get("timestamp"),
            "flow_id": raw.get("flow_id"),
            "src_ip": raw.get("src_ip"),
            "src_port": raw.get("src_port"),
            "dest_ip": raw.get("dest_ip"),
            "dest_port": raw.get("dest_port"),
            "proto": raw.get("proto"),
            "app_proto": raw.get("app_proto"),
            "dns_type": dns.get("type"),
            "dns_id": dns.get("id"),
            "rrname": rrname,
            "rrtype": rrtype,
            "rcode": rcode,
            "answers": answers,
            "alert_signature": alert.get("signature"),
            "alert_signature_id": alert.get("signature_id"),
            "alert_category": alert.get("category"),
            "alert_severity": alert.get("severity"),
        }

        return {k: v for k, v in extracted.items() if v not in ("", None, [], {})}

    def first_dns_value(
        self,
        dns: Dict[str, Any],
        direct_keys: List[str],
        nested_keys: List[str],
        nested_field: str,
    ) -> str:
        for key in direct_keys:
            value = dns.get(key)
            if value not in ("", None, [], {}):
                return str(value)

        for nested_key in nested_keys:
            nested = dns.get(nested_key)
            if isinstance(nested, list):
                for item in nested:
                    if isinstance(item, dict):
                        value = item.get(nested_field)
                        if value not in ("", None, [], {}):
                            return str(value)
            elif isinstance(nested, dict):
                value = nested.get(nested_field)
                if value not in ("", None, [], {}):
                    return str(value)

        return ""

    def extract_answers(self, dns: Dict[str, Any]) -> List[str]:
        result: List[str] = []

        for key in ["answers", "authorities"]:
            values = dns.get(key)
            if isinstance(values, list):
                for item in values:
                    if not isinstance(item, dict):
                        continue
                    rdata = item.get("rdata") or item.get("addr") or item.get("data")
                    rrname = item.get("rrname")
                    rrtype = item.get("rrtype")
                    parts = [str(v) for v in [rrname, rrtype, rdata] if v not in ("", None)]
                    if parts:
                        result.append(" ".join(parts))

        rdata = dns.get("rdata")
        if rdata:
            result.append(str(rdata))

        return result[:20]

    def classify(self, raw: Dict[str, Any], extracted: Dict[str, Any]) -> Tuple[str, int, List[str], List[str]]:
        event_type = str(extracted.get("event_type", "")).lower()
        rrname = str(extracted.get("rrname", "")).lower().strip(".")
        rrtype = str(extracted.get("rrtype", "")).upper()
        rcode = str(extracted.get("rcode", "")).upper()
        answers = extracted.get("answers", [])

        category = "suricata_dns_query"
        risk_score = 2
        reasons = ["Suricata EVE DNS 이벤트"]

        alert_severity = extracted.get("alert_severity")
        alert_signature = extracted.get("alert_signature")

        if event_type == "alert":
            severity = self.safe_int(alert_severity, default=3)
            if severity <= 1:
                risk_score = 9
            elif severity == 2:
                risk_score = 8
            elif severity == 3:
                risk_score = 7
            else:
                risk_score = 6

            category = "suricata_dns_alert"
            reasons.append(f"Suricata alert 이벤트와 DNS 객체 동시 존재: severity={alert_severity}, signature={alert_signature}")

        suspicious_hits = TextUtils.contains_any(rrname, self.rules.SUSPICIOUS_DNS_KEYWORDS)
        if suspicious_hits:
            risk_score = max(risk_score, 7)
            category = "suspicious_dns_query"
            reasons.append(f"의심 DNS/도메인 키워드 발견: {', '.join(suspicious_hits[:6])}")

        if rcode in {"NXDOMAIN", "3"}:
            risk_score = max(risk_score, 3)
            reasons.append("DNS NXDOMAIN 응답")

        if rrtype == "TXT":
            risk_score = max(risk_score, 4)
            reasons.append("TXT 레코드 질의")

        dga_score, dga_reasons = self.score_domain_shape(rrname)
        if dga_score >= 7:
            risk_score = max(risk_score, 7)
            category = "possible_dga_or_dns_tunneling"
            reasons.extend(dga_reasons)
        elif dga_score >= 5:
            risk_score = max(risk_score, 5)
            reasons.extend(dga_reasons)

        if rrtype == "TXT" and (len(rrname) >= 70 or self.max_label_length(rrname) >= 45):
            risk_score = max(risk_score, 7)
            category = "possible_dns_tunneling"
            reasons.append("TXT 질의와 긴 도메인 조합으로 DNS 터널링 가능성")

        if answers:
            reasons.append(f"DNS answer count={len(answers)}")

        risk_score = min(max(risk_score, 1), 10)
        mitre = self.rules.MITRE_BY_CATEGORY.get(category, ["T1071.004 Application Layer Protocol: DNS"])

        return category, risk_score, reasons, mitre

    def score_domain_shape(self, domain: str) -> Tuple[int, List[str]]:
        if not domain:
            return 1, []

        reasons: List[str] = []
        score = 1
        labels = [part for part in domain.split(".") if part]
        longest_label = max((len(label) for label in labels), default=0)
        entropy = self.shannon_entropy(domain)

        if len(domain) >= 90:
            score = max(score, 7)
            reasons.append(f"매우 긴 DNS 질의명: length={len(domain)}")
        elif len(domain) >= 70:
            score = max(score, 5)
            reasons.append(f"긴 DNS 질의명: length={len(domain)}")

        if longest_label >= 55:
            score = max(score, 7)
            reasons.append(f"매우 긴 DNS label: max_label_length={longest_label}")
        elif longest_label >= 40:
            score = max(score, 5)
            reasons.append(f"긴 DNS label: max_label_length={longest_label}")

        if len(labels) >= 6 and entropy >= 4.0:
            score = max(score, 7)
            reasons.append(f"다중 label + 높은 엔트로피: labels={len(labels)}, entropy={entropy:.2f}")
        elif entropy >= 4.2 and len(domain) >= 50:
            score = max(score, 5)
            reasons.append(f"높은 도메인 엔트로피: entropy={entropy:.2f}")

        return score, reasons

    def shannon_entropy(self, value: str) -> float:
        if not value:
            return 0.0

        counts: Dict[str, int] = {}
        for ch in value:
            counts[ch] = counts.get(ch, 0) + 1

        total = len(value)
        entropy = 0.0
        for count in counts.values():
            p = count / total
            entropy -= p * math.log2(p)

        return entropy

    def max_label_length(self, domain: str) -> int:
        return max((len(part) for part in domain.split(".") if part), default=0)

    def safe_int(self, value: Any, default: int = 0) -> int:
        try:
            return int(value)
        except Exception:
            return default

    def build_level(self, raw: Dict[str, Any], risk_score: int) -> str:
        alert = raw.get("alert") if isinstance(raw.get("alert"), dict) else {}
        severity = alert.get("severity")
        if severity is not None:
            return f"suricata_severity_{severity}"
        return TextUtils.risk_level_from_score(risk_score)

    def build_message(self, raw: Dict[str, Any], extracted: Dict[str, Any], reasons: List[str]) -> str:
        compact = {
            "timestamp": raw.get("timestamp"),
            "event_type": raw.get("event_type"),
            "src_ip": raw.get("src_ip"),
            "src_port": raw.get("src_port"),
            "dest_ip": raw.get("dest_ip"),
            "dest_port": raw.get("dest_port"),
            "proto": raw.get("proto"),
            "app_proto": raw.get("app_proto"),
            "dns": raw.get("dns"),
            "alert": raw.get("alert"),
            "reasons": reasons,
        }
        return json.dumps(compact, ensure_ascii=False, default=str)

    def build_correlation_key(self, event: NormalizedEvent) -> str:
        x = event.extracted
        rrname = TextUtils.normalize_path_like(str(x.get("rrname", "")))
        src_ip = str(x.get("src_ip", "unknown-src"))
        dest_ip = str(x.get("dest_ip", "unknown-dst"))
        flow_id = str(x.get("flow_id", ""))

        if flow_id:
            return f"suricata|flow|{flow_id}"

        if rrname:
            return f"suricata|dns|{src_ip}|{dest_ip}|{rrname}"

        return f"suricata|category|{event.category}"



# ============================================================
# 9. 이벤트 정규화
# ============================================================

class EventNormalizer:
    def __init__(self, xml_parser: EventXmlParser, field_extractor: FieldExtractor, classifier: RiskClassifier):
        self.xml_parser = xml_parser
        self.field_extractor = field_extractor
        self.classifier = classifier

    def normalize(self, raw: Dict[str, Any], source_name: str, log_name: str) -> NormalizedEvent:
        event_id = int(raw.get("Id") or 0)
        message = str(raw.get("Message") or "")
        xml_text = str(raw.get("Xml") or "")

        event_data = self.xml_parser.parse(xml_text)
        extracted = self.field_extractor.extract(source_name, event_id, message, event_data)

        category, risk_score, reasons, mitre = self.classifier.classify(
            source_name=source_name,
            event_id=event_id,
            message=message,
            event_data=event_data,
            extracted=extracted,
        )

        event = NormalizedEvent(
            event_uid=str(uuid.uuid4()),
            source_name=source_name,
            log_name=log_name,
            record_id=str(raw.get("RecordId") or event_data.get("_System_EventRecordID") or ""),
            time_created=str(raw.get("TimeCreated") or event_data.get("_System_TimeCreated") or ""),
            event_id=event_id,
            provider_name=str(raw.get("ProviderName") or event_data.get("_System_ProviderName") or ""),
            level=str(raw.get("LevelDisplayName") or event_data.get("_System_Level") or ""),
            machine_name=str(raw.get("MachineName") or event_data.get("_System_Computer") or ""),
            message=TextUtils.truncate_text(message, 1800),
            category=category,
            risk_score=risk_score,
            risk_level=TextUtils.risk_level_from_score(risk_score),
            reasons=reasons,
            mitre_techniques=mitre,
            event_data=event_data,
            extracted=extracted,
            correlation_key="",
        )

        event.correlation_key = self.build_correlation_key(event)
        return event

    def build_correlation_key(self, event: NormalizedEvent) -> str:
        machine = event.machine_name or "unknown-host"
        category = event.category
        x = event.extracted

        process_guid = str(x.get("process_guid", "")).strip()
        if process_guid:
            return f"{machine}|process_guid|{process_guid}"

        query_name = TextUtils.normalize_path_like(str(x.get("query_name", "")))
        if query_name and category in {"dns_query", "suspicious_dns_query"}:
            return f"{machine}|dns|{query_name}"

        destination = TextUtils.first_non_empty(str(x.get("destination_ip", "")), str(x.get("destination_hostname", "")))
        destination_port = str(x.get("destination_port", "")).strip()
        if destination and category in {"network_connection", "suspicious_network_connection"}:
            return f"{machine}|network|{destination}|{destination_port}"

        target_object = TextUtils.normalize_path_like(str(x.get("target_object", "")))
        if target_object and category in {"registry_value_set", "possible_persistence_registry"}:
            return f"{machine}|registry|{target_object}"

        target_user = TextUtils.normalize_path_like(str(x.get("target_user", "")))
        if target_user and category in {
            "login_success",
            "login_failed",
            "account_created",
            "account_enabled",
            "account_deleted",
            "group_member_added",
            "account_changed",
            "account_locked",
            "explicit_credential_logon",
            "special_privilege_logon",
            "remote_interactive_logon",
        }:
            return f"{machine}|account|{category}|{target_user}"

        image = TextUtils.normalize_path_like(str(x.get("image", "")))
        parent_image = TextUtils.normalize_path_like(str(x.get("parent_image", "")))
        if image and category in {
            "process_creation",
            "suspicious_command_execution",
            "collector_self_event",
            "benign_windows_scheduled_task",
        }:
            return f"{machine}|process|{parent_image}|{image}"

        threat_name = TextUtils.normalize_path_like(str(x.get("threat_name", "")))
        if threat_name and category.startswith("malware"):
            return f"{machine}|defender|{threat_name}"

        return f"{machine}|category|{category}"


# ============================================================
# 10. Case 그룹화
# ============================================================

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


# ============================================================
# 11. LLM Payload
# ============================================================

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


# ============================================================
# 12. Markdown 보고서
# ============================================================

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



# ============================================================
# 13. LLM 설명형 보고서 생성
# ============================================================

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



# ============================================================
# 13. 전체 실행
# ============================================================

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


# ============================================================
# 14. CLI
# ============================================================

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


# ============================================================
# 15. 객체 조립 및 실행
# ============================================================

def build_analyzer(config: AnalyzerConfig) -> SecurityLogAnalyzer:
    output_dir = Path(config.output)

    collector = PowerShellEventCollector(timeout_seconds=180)
    xml_parser = EventXmlParser()
    field_extractor = FieldExtractor()
    classifier = RiskClassifier()
    normalizer = EventNormalizer(xml_parser, field_extractor, classifier)
    grouper = CaseGrouper(config.min_risk_score, config.case_gap_minutes)
    payload_builder = LLMPayloadBuilder(config.llm_max_cases)
    report_generator = MarkdownReportGenerator()
    writer = ResultWriter(output_dir)
    suricata_collector = SuricataEveDnsCollector() if config.suricata_eve_json else None
    suricata_normalizer = SuricataDnsNormalizer() if config.suricata_eve_json else None
    llm_report_generator = LLMExplainedReportGenerator(config, writer) if config.enable_llm_report else None

    return SecurityLogAnalyzer(
        config=config,
        collector=collector,
        normalizer=normalizer,
        grouper=grouper,
        payload_builder=payload_builder,
        report_generator=report_generator,
        writer=writer,
        suricata_collector=suricata_collector,
        suricata_normalizer=suricata_normalizer,
        llm_report_generator=llm_report_generator,
    )


def main() -> int:
    config = CLI.parse_args()
    analyzer = build_analyzer(config)
    return analyzer.run()


if __name__ == "__main__":
    raise SystemExit(main())
