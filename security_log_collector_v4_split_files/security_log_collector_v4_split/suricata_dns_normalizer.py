from __future__ import annotations

import json
import math
import uuid
from typing import Any, Dict, List, Tuple

from .normalized_event import NormalizedEvent
from .security_rules import SecurityRules
from .text_utils import TextUtils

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
