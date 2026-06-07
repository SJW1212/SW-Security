from __future__ import annotations

from typing import Dict
from .log_source import LogSource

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
