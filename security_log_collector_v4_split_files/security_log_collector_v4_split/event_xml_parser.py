from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any, Dict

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
