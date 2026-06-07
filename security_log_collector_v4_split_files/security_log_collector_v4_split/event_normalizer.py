from __future__ import annotations

import uuid
from typing import Any, Dict

from .event_xml_parser import EventXmlParser
from .field_extractor import FieldExtractor
from .normalized_event import NormalizedEvent
from .risk_classifier import RiskClassifier
from .text_utils import TextUtils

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
