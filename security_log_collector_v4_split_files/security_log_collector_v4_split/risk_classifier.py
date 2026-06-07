from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .security_rules import SecurityRules
from .text_utils import TextUtils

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
