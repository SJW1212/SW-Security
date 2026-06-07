from __future__ import annotations

from typing import Any, Dict

from .text_utils import TextUtils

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
