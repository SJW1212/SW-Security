"""
Wazuh/Source SIEM LLM Reporter MVP v0.6

Runtime:
- Python 3.10+

Optional dependency:
- openai>=1.0.0 only if --use-llm is enabled

Main changes in v0.6:
- Added case-level classification and summary.
- Added answer-key based evaluation.
- Added --answer-key for evaluating generated incidents and reports against labeled ground truth.
- Added --make-answer-key for creating a synthetic answer key from JSONL input.
- Added evaluation_answer_key.json output.
- Added incident precision/recall, over-merge rate, split rate, information recall, hallucination rate, action precision/recall, and masking success rate.

Main features:
1. Session-based incident grouping is the default.
2. Fixed bucket grouping is available with --group-mode bucket.
3. Large synthetic Source SIEM/Wazuh-style sample data generation.
4. Combined JSON output at reports/results.json.
5. Per-incident JSON output.
6. Optional Markdown reports.
7. summary_by_type for attack/category-level compression analysis.
8. Safe demo mode when --input is omitted.
9. Built-in self-tests.

Recommended commands:

1) Generate large sample data:
   python wazuh_llm_reporter_mvp.py --make-sample sample_alerts_large.jsonl

2) Process large sample data and create JSON result:
   python wazuh_llm_reporter_mvp.py --input sample_alerts_large.jsonl --output reports --min-level 7 --report-format json --print-json

3) Compare old bucket grouping:
   python wazuh_llm_reporter_mvp.py --input sample_alerts_large.jsonl --output reports_bucket --group-mode bucket --group-window 10 --report-format json

4) Demo mode, no input required:
   python wazuh_llm_reporter_mvp.py --report-format json --print-json

5) Real Wazuh alerts:
   python wazuh_llm_reporter_mvp.py --input /var/ossec/logs/alerts/alerts.json --output reports --min-level 7 --report-format json

6) Generate synthetic answer key from sample data:
   python wazuh_llm_reporter_mvp.py --input sample_alerts_large.jsonl --make-answer-key answer_key_large.json

7) Evaluate with answer key:
   python wazuh_llm_reporter_mvp.py --input sample_alerts_large.jsonl --answer-key answer_key_large.json --output reports_eval --report-format json

7-1) Change case grouping granularity:
   python wazuh_llm_reporter_mvp.py --input sample_alerts_large.jsonl --output reports_case --case-mode type_time --case-window 60

8) Self-test:
   python wazuh_llm_reporter_mvp.py --self-test

Security principle:
- Raw logs are not sent to the LLM.
- Internal IP, host, user, and file path values are masked before report generation.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import ipaddress
import json
import os
import random
import re
import shutil
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


# =============================================================================
# Data models
# =============================================================================


@dataclasses.dataclass
class NormalizedAlert:
    alert_id: str
    timestamp: datetime
    agent_id: str
    agent_name: str
    rule_id: str
    rule_level: int
    rule_description: str
    rule_groups: List[str]
    mitre_ids: List[str]
    source_ip: Optional[str]
    destination_ip: Optional[str]
    user: Optional[str]
    location: Optional[str]
    raw_summary: str
    raw: Dict[str, Any]


@dataclasses.dataclass
class Incident:
    incident_id: str
    title: str
    start_time: datetime
    end_time: datetime
    max_rule_level: int
    alert_count: int
    agents: List[str]
    source_ips: List[str]
    destination_ips: List[str]
    rule_ids: List[str]
    rule_groups: List[str]
    mitre_ids: List[str]
    evidence: List[str]
    alerts: List[NormalizedAlert]
    risk_score: float


# =============================================================================
# JSON alert reading
# =============================================================================


def read_json_lines(path: Path) -> Iterable[Dict[str, Any]]:
    """Read newline-delimited JSON alerts.

    Wazuh alerts.json is generally JSONL: one JSON object per line.
    Invalid JSON lines are skipped so one bad line does not break the pipeline.
    """
    with path.open("r", encoding="utf-8", errors="replace") as file_obj:
        for line_no, line in enumerate(file_obj, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                print(f"[WARN] Skip invalid JSON at line {line_no}: {exc}", file=sys.stderr)
                continue
            if not isinstance(value, dict):
                print(f"[WARN] Skip non-object JSON at line {line_no}", file=sys.stderr)
                continue
            yield value


def parse_timestamp(value: Any) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    text = str(value)
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except ValueError:
        return datetime.now(timezone.utc)


# =============================================================================
# Normalization
# =============================================================================


def first_present(data: Dict[str, Any], paths: List[str]) -> Optional[Any]:
    for path in paths:
        current: Any = data
        found = True
        for part in path.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                found = False
                break
        if found and current not in (None, ""):
            return current
    return None


def safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def normalize_alert(raw: Dict[str, Any]) -> NormalizedAlert:
    rule = raw.get("rule", {}) if isinstance(raw.get("rule"), dict) else {}
    agent = raw.get("agent", {}) if isinstance(raw.get("agent"), dict) else {}

    source_ip = first_present(raw, [
        "data.srcip",
        "data.src_ip",
        "data.source.ip",
        "srcip",
        "src_ip",
        "source.ip",
    ])
    destination_ip = first_present(raw, [
        "data.dstip",
        "data.dst_ip",
        "data.destination.ip",
        "dstip",
        "dst_ip",
        "destination.ip",
    ])
    user = first_present(raw, [
        "data.user",
        "data.username",
        "data.dstuser",
        "data.srcuser",
        "user.name",
    ])

    mitre = rule.get("mitre", {}) if isinstance(rule.get("mitre"), dict) else {}
    mitre_ids = mitre.get("id", []) or []
    if isinstance(mitre_ids, str):
        mitre_ids = [mitre_ids]

    groups = rule.get("groups", []) or []
    if isinstance(groups, str):
        groups = [groups]

    try:
        raw_for_hash = json.dumps(raw, sort_keys=True, default=str).encode("utf-8")
    except TypeError:
        raw_for_hash = repr(raw).encode("utf-8")

    alert_id = str(raw.get("id") or raw.get("timestamp") or hashlib.sha1(raw_for_hash).hexdigest()[:12])
    description = str(rule.get("description") or raw.get("description") or "No description")

    summary_parts = [description]
    if source_ip:
        summary_parts.append(f"source={source_ip}")
    if destination_ip:
        summary_parts.append(f"destination={destination_ip}")
    if user:
        summary_parts.append(f"user={user}")

    return NormalizedAlert(
        alert_id=alert_id,
        timestamp=parse_timestamp(raw.get("timestamp")),
        agent_id=str(agent.get("id") or "unknown"),
        agent_name=str(agent.get("name") or "unknown-agent"),
        rule_id=str(rule.get("id") or "unknown-rule"),
        rule_level=safe_int(rule.get("level"), 0),
        rule_description=description,
        rule_groups=[str(group) for group in groups],
        mitre_ids=[str(mitre_id) for mitre_id in mitre_ids],
        source_ip=str(source_ip) if source_ip else None,
        destination_ip=str(destination_ip) if destination_ip else None,
        user=str(user) if user else None,
        location=str(raw.get("location") or "unknown-location"),
        raw_summary=" | ".join(summary_parts),
        raw=raw,
    )


# =============================================================================
# Grouping and scoring
# =============================================================================


def time_bucket(timestamp: datetime, minutes: int) -> datetime:
    """Return the start time of a fixed-width time bucket.

    This implementation supports windows larger than 60 minutes. The previous
    minute-only implementation made --case-window 60 and --case-window 180 behave
    almost the same because it only changed the minute field inside the current
    hour.
    """
    if minutes <= 0:
        raise ValueError("Grouping window must be greater than zero minutes.")
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    epoch = datetime(1970, 1, 1, tzinfo=timestamp.tzinfo)
    bucket_seconds = minutes * 60
    elapsed_seconds = int((timestamp - epoch).total_seconds())
    bucket_start_seconds = (elapsed_seconds // bucket_seconds) * bucket_seconds
    return epoch + timedelta(seconds=bucket_start_seconds)


def primary_group(alert: NormalizedAlert) -> str:
    return alert.rule_groups[0] if alert.rule_groups else alert.rule_id


def grouping_key(alert: NormalizedAlert) -> Tuple[str, str, str, str]:
    """Return the stable non-time key used to decide whether alerts are related."""
    return (
        alert.agent_id,
        primary_group(alert),
        alert.source_ip or "no-source",
        alert.destination_ip or "no-destination",
    )


def make_incident_from_alerts(grouped_alerts: List[NormalizedAlert], index: int) -> Incident:
    if not grouped_alerts:
        raise ValueError("Cannot create an incident from an empty alert group.")

    grouped_alerts = sorted(grouped_alerts, key=lambda item: item.timestamp)
    start_time = grouped_alerts[0].timestamp
    end_time = grouped_alerts[-1].timestamp
    max_level = max(alert.rule_level for alert in grouped_alerts)
    agents = sorted({alert.agent_name for alert in grouped_alerts})
    source_ips = sorted({alert.source_ip for alert in grouped_alerts if alert.source_ip})
    destination_ips = sorted({alert.destination_ip for alert in grouped_alerts if alert.destination_ip})
    rule_ids = sorted({alert.rule_id for alert in grouped_alerts})
    rule_groups = sorted({group for alert in grouped_alerts for group in alert.rule_groups})
    mitre_ids = sorted({mitre_id for alert in grouped_alerts for mitre_id in alert.mitre_ids})
    evidence = build_evidence(grouped_alerts)
    risk_score = calculate_risk_score(max_level, len(grouped_alerts), bool(mitre_ids))
    title = make_incident_title(rule_groups, grouped_alerts[0].rule_description)
    incident_id = f"INC-{start_time.strftime('%Y%m%d%H%M')}-{index:04d}"

    return Incident(
        incident_id=incident_id,
        title=title,
        start_time=start_time,
        end_time=end_time,
        max_rule_level=max_level,
        alert_count=len(grouped_alerts),
        agents=agents,
        source_ips=source_ips,
        destination_ips=destination_ips,
        rule_ids=rule_ids,
        rule_groups=rule_groups,
        mitre_ids=mitre_ids,
        evidence=evidence,
        alerts=grouped_alerts,
        risk_score=risk_score,
    )


def group_alerts_bucket(alerts: List[NormalizedAlert], window_minutes: int = 10) -> List[Incident]:
    """Old fixed time bucket grouping.

    This mode is retained for comparison. It can split one logical incident when
    alerts cross a fixed 10-minute clock boundary.
    """
    buckets: Dict[Tuple[str, str, str, str, datetime], List[NormalizedAlert]] = defaultdict(list)

    for alert in alerts:
        key = (*grouping_key(alert), time_bucket(alert.timestamp, window_minutes))
        buckets[key].append(alert)

    incidents: List[Incident] = []
    for index, (_key, grouped_alerts) in enumerate(sorted(buckets.items(), key=lambda item: item[0][-1]), start=1):
        incidents.append(make_incident_from_alerts(grouped_alerts, index=index))
    return incidents


def group_alerts_session(alerts: List[NormalizedAlert], session_gap_minutes: int = 10) -> List[Incident]:
    """Session-based grouping.

    Alerts with the same non-time key are grouped into the same incident as long
    as the gap between consecutive alerts does not exceed session_gap_minutes.
    This prevents artificial splits caused by fixed bucket boundaries.
    """
    if session_gap_minutes <= 0:
        raise ValueError("Session gap must be greater than zero minutes.")

    by_key: Dict[Tuple[str, str, str, str], List[NormalizedAlert]] = defaultdict(list)
    for alert in alerts:
        by_key[grouping_key(alert)].append(alert)

    raw_incident_groups: List[List[NormalizedAlert]] = []
    max_gap = timedelta(minutes=session_gap_minutes)

    for _key, related_alerts in by_key.items():
        related_alerts = sorted(related_alerts, key=lambda item: item.timestamp)
        current_group: List[NormalizedAlert] = []
        previous_timestamp: Optional[datetime] = None

        for alert in related_alerts:
            if not current_group:
                current_group = [alert]
                previous_timestamp = alert.timestamp
                continue

            assert previous_timestamp is not None
            if alert.timestamp - previous_timestamp <= max_gap:
                current_group.append(alert)
            else:
                raw_incident_groups.append(current_group)
                current_group = [alert]
            previous_timestamp = alert.timestamp

        if current_group:
            raw_incident_groups.append(current_group)

    raw_incident_groups.sort(key=lambda group: group[0].timestamp)
    return [make_incident_from_alerts(group, index=index) for index, group in enumerate(raw_incident_groups, start=1)]


def group_alerts(
    alerts: List[NormalizedAlert],
    window_minutes: int = 10,
    mode: str = "session",
    session_gap_minutes: Optional[int] = None,
) -> List[Incident]:
    """Group alerts into incidents.

    mode="session" is the default and recommended mode.
    mode="bucket" preserves the earlier fixed-bucket behavior.
    """
    if mode == "bucket":
        return group_alerts_bucket(alerts, window_minutes=window_minutes)
    if mode == "session":
        return group_alerts_session(alerts, session_gap_minutes=session_gap_minutes or window_minutes)
    raise ValueError("Grouping mode must be one of: session, bucket")


def build_evidence(alerts: List[NormalizedAlert]) -> List[str]:
    if not alerts:
        return []

    evidence = []
    max_level = max(alert.rule_level for alert in alerts)
    evidence.append(f"{len(alerts)} related alert(s) were observed in the grouping window.")
    evidence.append(f"Maximum Source SIEM rule level: {max_level}.")

    groups = sorted({group for alert in alerts for group in alert.rule_groups})
    if groups:
        evidence.append(f"Matched rule group(s): {', '.join(groups)}.")

    mitre_ids = sorted({mitre_id for alert in alerts for mitre_id in alert.mitre_ids})
    if mitre_ids:
        evidence.append(f"Mapped MITRE ATT&CK technique(s): {', '.join(mitre_ids)}.")

    descriptions = sorted({alert.rule_description for alert in alerts})[:3]
    for description in descriptions:
        evidence.append(f"Rule description: {description}")

    return evidence


def calculate_risk_score(max_rule_level: int, alert_count: int, has_mitre: bool) -> float:
    level_score = min(max_rule_level, 15) / 15 * 6.0
    frequency_score = min(alert_count, 20) / 20 * 3.0
    mitre_score = 1.0 if has_mitre else 0.0
    return round(min(level_score + frequency_score + mitre_score, 10.0), 2)


def severity_from_score(score: float) -> str:
    if score >= 8:
        return "Critical"
    if score >= 6:
        return "High"
    if score >= 3:
        return "Medium"
    return "Low"


def make_incident_title(rule_groups: List[str], fallback_description: str) -> str:
    joined_groups = " ".join(rule_groups).lower()
    description = fallback_description.lower()

    if "dns" in joined_groups or "dns" in description:
        return "DNS-related suspicious security event"
    if "authentication" in joined_groups or "login" in description or "ssh" in description:
        return "Repeated authentication-related security event"
    if "fim" in joined_groups or "integrity" in description or "file" in description:
        return "File integrity monitoring event"
    if "suricata" in joined_groups or "ids" in joined_groups:
        return "Network IDS security event"
    return fallback_description[:80]


# =============================================================================
# Privacy masking
# =============================================================================


class PrivacyMasker:
    def __init__(self) -> None:
        self.entity_map: Dict[str, str] = {}
        self.counters: Dict[str, int] = defaultdict(int)

    def mask_ip(self, value: Optional[str]) -> Optional[str]:
        if not value:
            return value
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return self._stable_mask("unknown_ip", value)

        if ip.is_private:
            return self._stable_mask("internal_ip", value)
        return self._stable_mask("external_ip", value)

    def mask_user(self, value: Optional[str]) -> Optional[str]:
        if not value:
            return value
        return self._stable_mask("user", value)

    def mask_host(self, value: Optional[str]) -> Optional[str]:
        if not value:
            return value
        return self._stable_mask("host", value)

    def mask_path(self, value: Optional[str]) -> Optional[str]:
        if not value:
            return value
        if value.startswith("/var/log"):
            return "/var/log/[masked]"
        if value.startswith("/home"):
            return "/home/[masked]"
        if re.match(r"^[A-Za-z]:\\", value):
            return "C:\\[masked]"
        return "[masked_path]"

    def _stable_mask(self, prefix: str, original: str) -> str:
        key = f"{prefix}:{original}"
        if key in self.entity_map:
            return self.entity_map[key]
        self.counters[prefix] += 1
        masked = f"{prefix}_{self.counters[prefix]:02d}"
        self.entity_map[key] = masked
        return masked

    def mask_incident(self, incident: Incident) -> Dict[str, Any]:
        return {
            "incident_id": incident.incident_id,
            "title": incident.title,
            "start_time": incident.start_time.isoformat(),
            "end_time": incident.end_time.isoformat(),
            "severity": severity_from_score(incident.risk_score),
            "risk_score": incident.risk_score,
            "max_rule_level": incident.max_rule_level,
            "alert_count": incident.alert_count,
            "agents": [self.mask_host(agent) for agent in incident.agents],
            "source_ips": [self.mask_ip(ip) for ip in incident.source_ips],
            "destination_ips": [self.mask_ip(ip) for ip in incident.destination_ips],
            "rule_ids": incident.rule_ids,
            "rule_groups": incident.rule_groups,
            "mitre_ids": incident.mitre_ids,
            "evidence": incident.evidence,
        }


# =============================================================================
# Report generation
# =============================================================================


def local_report(masked_incident: Dict[str, Any]) -> str:
    title = masked_incident["title"]
    severity = masked_incident["severity"]
    groups = " ".join(masked_incident.get("rule_groups", [])).lower()
    evidence = masked_incident.get("evidence", [])

    possible_attack = infer_possible_attack(title, groups, evidence)
    actions = recommend_actions(possible_attack)
    false_positive = infer_false_positive_note(possible_attack)

    evidence_md = "\n".join(f"- {item}" for item in evidence) or "- No evidence was included in the normalized incident."
    actions_md = "\n".join(f"{index + 1}. {action}" for index, action in enumerate(actions))

    return f"""# Security Incident Report

## 1. Summary
{title} was grouped from {masked_incident['alert_count']} alert(s) between {masked_incident['start_time']} and {masked_incident['end_time']}.

## 2. Severity
- Severity: **{severity}**
- Risk score: **{masked_incident['risk_score']} / 10**
- Maximum SIEM rule level: **{masked_incident['max_rule_level']}**

## 3. Evidence
{evidence_md}

## 4. Possible Attack Type
{possible_attack}

## 5. False Positive Possibility
{false_positive}

## 6. Recommended Actions
{actions_md}

## 7. Certainty Boundary
- Confirmed: This report is based on the grouped alert metadata and rule evidence above.
- Not confirmed: Successful compromise, malware infection, account takeover, or data exfiltration are not confirmed unless explicitly present in the original alerts.
"""


def infer_possible_attack(title: str, groups: str, evidence: List[str]) -> str:
    text = (title + " " + groups + " " + " ".join(evidence)).lower()
    if "dns" in text and "tunnel" in text:
        return "Possible DNS tunneling or suspicious DNS activity."
    if "dns" in text and "amplification" in text:
        return "Possible DNS amplification or reflection-related activity."
    if "dns" in text and ("spoof" in text or "txid" in text or "mismatch" in text):
        return "Possible DNS spoofing attempt or abnormal DNS response behavior."
    if "dns" in text:
        return "Possible DNS-related anomaly."
    if "authentication" in text or "ssh" in text or "login" in text:
        return "Possible brute-force, credential stuffing, or repeated authentication failure."
    if "file" in text or "fim" in text or "integrity" in text:
        return "Possible unauthorized file modification or legitimate administrative change."
    if "suricata" in text or "ids" in text:
        return "Possible network intrusion detection event."
    return "Security-relevant anomaly. Further validation is required."


def recommend_actions(possible_attack: str) -> List[str]:
    lower = possible_attack.lower()
    if "dns" in lower:
        return [
            "Review DNS server and resolver logs for repeated suspicious queries or responses.",
            "Check whether the source and destination entities are expected to communicate.",
            "Verify DNS configuration, cache behavior, and recent network changes.",
            "Monitor whether similar DNS alerts recur within the next observation window.",
        ]
    if "brute" in lower or "authentication" in lower:
        return [
            "Check whether any login attempt succeeded after repeated failures.",
            "Review the affected account and source entity history.",
            "Apply rate limiting, account lockout, or source blocking if the activity is confirmed malicious.",
            "Verify whether the event came from a known administrator or automation script.",
        ]
    if "file" in lower:
        return [
            "Compare the changed file against a known-good baseline.",
            "Check whether the change was made during an approved maintenance window.",
            "Review the process or user responsible for the change.",
            "Restore or quarantine the file if unauthorized modification is confirmed.",
        ]
    return [
        "Review the original alert context in the SIEM.",
        "Check whether the involved assets are critical systems.",
        "Correlate with recent alerts from the same source, destination, or rule group.",
        "Escalate for manual triage if repeated or high-severity alerts continue.",
    ]


def infer_false_positive_note(possible_attack: str) -> str:
    lower = possible_attack.lower()
    if "dns" in lower:
        return "A DNS alert can be caused by cache behavior, resolver changes, security device configuration, or benign testing. Treat this as suspicious until correlated with additional evidence."
    if "authentication" in lower or "brute" in lower:
        return "Repeated failures may also be caused by a user typing the wrong password, expired credentials, or a misconfigured script."
    if "file" in lower:
        return "File integrity alerts can be caused by normal updates, administrator changes, or scheduled deployments."
    return "The alert may be benign if it matches expected administrative activity or known network behavior."


async def llm_report(masked_incident: Dict[str, Any], model: str) -> str:
    try:
        from openai import OpenAI  # type: ignore
    except ImportError as exc:
        raise RuntimeError("Install openai package or run without --use-llm") from exc

    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        raise RuntimeError("OPENAI_API_KEY environment variable is missing")

    client = OpenAI(api_key=api_key)
    system_prompt = (
        "You are a defensive security analyst. Analyze only the provided masked Source SIEM incident JSON. "
        "Do not invent facts. Separate confirmed facts from possible interpretations. "
        "Provide defensive recommendations only. Do not provide offensive instructions."
    )
    user_prompt = f"""
Create a Korean Markdown security incident report from the following masked incident JSON.

Required sections:
1. 사건 요약
2. 위험도
3. 탐지 근거
4. 가능한 공격 유형
5. 오탐 가능성
6. 권장 대응
7. 추가 확인 항목
8. 확실한 사실과 추정의 구분

Incident JSON:
{json.dumps(masked_incident, ensure_ascii=False, indent=2)}
"""

    response = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        temperature=0.2,
    )
    return response.choices[0].message.content or ""


# =============================================================================
# Evaluation and JSON output
# =============================================================================


def calculate_compression_ratio(alert_count: int, incident_count: int) -> float:
    return 0.0 if alert_count == 0 else round(1 - (incident_count / alert_count), 6)


def incident_type_from_alert(alert: NormalizedAlert) -> str:
    text = " ".join(alert.rule_groups + [alert.rule_description]).lower()
    if "dns" in text and "tunnel" in text:
        return "dns_tunneling"
    if "dns" in text and "amplification" in text:
        return "dns_amplification"
    if "dns" in text and ("spoof" in text or "txid" in text or "mismatch" in text):
        return "dns_spoofing"
    if "dns" in text:
        return "dns_other"
    if "authentication" in text or "ssh" in text or "login" in text:
        return "authentication"
    if "fim" in text or "integrity" in text or "file" in text:
        return "file_integrity"
    return "other"


def incident_type_from_incident(incident: Incident) -> str:
    if not incident.alerts:
        return "other"
    return incident_type_from_alert(incident.alerts[0])


def build_summary_by_type(filtered_alerts: List[NormalizedAlert], incidents: List[Incident]) -> Dict[str, Dict[str, Any]]:
    alert_counts: Dict[str, int] = defaultdict(int)
    incident_counts: Dict[str, int] = defaultdict(int)

    for alert in filtered_alerts:
        alert_counts[incident_type_from_alert(alert)] += 1

    for incident in incidents:
        incident_counts[incident_type_from_incident(incident)] += 1

    all_types = sorted(set(alert_counts) | set(incident_counts))
    return {
        incident_type: {
            "alerts": alert_counts.get(incident_type, 0),
            "incidents": incident_counts.get(incident_type, 0),
            "compression_ratio": calculate_compression_ratio(
                alert_counts.get(incident_type, 0),
                incident_counts.get(incident_type, 0),
            ),
        }
        for incident_type in all_types
    }


def build_case_summary(
    incidents: List[Incident],
    masker: PrivacyMasker,
    case_window_minutes: int = 60,
    case_mode: str = "type_time",
) -> Dict[str, Any]:
    """Group incidents into higher-level cases.

    Incident is the lower-level forensic unit.
    Case is the higher-level analyst/reporting unit.

    case_mode:
    - none: do not create cases
    - type_time: attack_type + time bucket
    - type_asset_time: attack_type + primary destination + time bucket
    """
    if case_mode == "none":
        return {
            "case_count": 0,
            "case_window_minutes": case_window_minutes,
            "case_mode": case_mode,
            "cases": [],
        }
    if case_window_minutes <= 0:
        raise ValueError("--case-window must be greater than 0")
    if case_mode not in {"type_time", "type_asset_time"}:
        raise ValueError("--case-mode must be one of: none, type_time, type_asset_time")

    buckets: Dict[Tuple[str, str, datetime], List[Incident]] = defaultdict(list)
    for incident in incidents:
        attack_type = incident_type_from_incident(incident)
        asset_key = "all-assets"
        if case_mode == "type_asset_time":
            asset_key = incident.destination_ips[0] if incident.destination_ips else "no-destination"
        bucket_time = time_bucket(incident.start_time, case_window_minutes)
        buckets[(attack_type, asset_key, bucket_time)].append(incident)

    cases: List[Dict[str, Any]] = []
    for index, ((attack_type, asset_key, bucket_time), grouped_incidents) in enumerate(
        sorted(buckets.items(), key=lambda item: (item[0][2], item[0][0], item[0][1])),
        start=1,
    ):
        grouped_incidents = sorted(grouped_incidents, key=lambda item: item.start_time)
        start_time = min(incident.start_time for incident in grouped_incidents)
        end_time = max(incident.end_time for incident in grouped_incidents)
        total_alert_count = sum(incident.alert_count for incident in grouped_incidents)
        max_rule_level = max(incident.max_rule_level for incident in grouped_incidents)
        max_risk_score = max(incident.risk_score for incident in grouped_incidents)
        source_ips = sorted({ip for incident in grouped_incidents for ip in incident.source_ips})
        destination_ips = sorted({ip for incident in grouped_incidents for ip in incident.destination_ips})
        agents = sorted({agent for incident in grouped_incidents for agent in incident.agents})
        rule_groups = sorted({group for incident in grouped_incidents for group in incident.rule_groups})
        mitre_ids = sorted({mitre_id for incident in grouped_incidents for mitre_id in incident.mitre_ids})
        incident_ids = [incident.incident_id for incident in grouped_incidents]

        masked_sources = [masker.mask_ip(ip) for ip in source_ips]
        masked_destinations = [masker.mask_ip(ip) for ip in destination_ips]
        masked_agents = [masker.mask_host(agent) for agent in agents]

        case_id = f"CASE-{start_time.strftime('%Y%m%d%H%M')}-{index:04d}"
        case_title = f"{attack_type} case summary"
        case_summary_text = (
            f"{len(grouped_incidents)} incident(s) and {total_alert_count} alert(s) were grouped "
            f"as a higher-level {attack_type} case between {start_time.isoformat()} and {end_time.isoformat()}."
        )

        cases.append({
            "case_id": case_id,
            "title": case_title,
            "attack_type": attack_type,
            "case_mode": case_mode,
            "case_bucket_start": bucket_time.isoformat(),
            "start_time": start_time.isoformat(),
            "end_time": end_time.isoformat(),
            "severity": severity_from_score(max_risk_score),
            "max_risk_score": max_risk_score,
            "max_rule_level": max_rule_level,
            "incident_count": len(grouped_incidents),
            "total_alert_count": total_alert_count,
            "compression_from_incidents": calculate_compression_ratio(len(grouped_incidents), 1),
            "source_ips": masked_sources,
            "destination_ips": masked_destinations,
            "agents": masked_agents,
            "rule_groups": rule_groups,
            "mitre_ids": mitre_ids,
            "incident_ids": incident_ids,
            "summary": case_summary_text,
            "recommended_review_order": "Review cases first, then drill down into incident_ids only when needed.",
        })

    type_counts: Dict[str, int] = defaultdict(int)
    for case in cases:
        type_counts[case["attack_type"]] += 1

    return {
        "case_count": len(cases),
        "case_window_minutes": case_window_minutes,
        "case_mode": case_mode,
        "grouping_key": "attack_type + time_window" if case_mode == "type_time" else "attack_type + destination_ip + time_window",
        "incident_to_case_compression_ratio": calculate_compression_ratio(len(incidents), len(cases)),
        "case_count_by_type": dict(sorted(type_counts.items())),
        "cases": cases,
    }


def write_evaluation_summary(alert_count: int, incident_count: int, output_dir: Path) -> None:
    compression_ratio = calculate_compression_ratio(alert_count, incident_count)
    markdown = f"""# Evaluation Summary

## Alert Compression
- Original alert count after filter: {alert_count}
- Generated incident count: {incident_count}
- Compression ratio: {compression_ratio:.2%}

## Interpretation
Compression ratio alone is not sufficient. Next evaluation step should compare generated incidents against a labeled answer key and calculate Incident Precision, Incident Recall, Over-merge Rate, and Split Rate.
"""
    (output_dir / "evaluation_summary.md").write_text(markdown, encoding="utf-8")


def write_results_json(results: Dict[str, Any], output_dir: Path) -> None:
    (output_dir / "results.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")


# =============================================================================
# Answer-key based evaluation
# =============================================================================


def parse_answer_time(value: Any) -> Optional[datetime]:
    if value in (None, ""):
        return None
    return parse_timestamp(value)


def normalize_attack_type(value: Any) -> str:
    return str(value or "other").strip().lower().replace(" ", "_").replace("-", "_")


def attack_type_requirements(attack_type: str) -> Dict[str, List[str]]:
    common_forbidden = [
        "confirmed compromise",
        "confirmed malware infection",
        "confirmed account takeover",
        "confirmed data exfiltration",
        "attack succeeded",
    ]
    defaults = {
        "dns_spoofing": {
            "required_facts": ["DNS Spoofing", "TXID", "DNS-related suspicious"],
            "required_actions": ["Review DNS server", "Verify DNS configuration", "Monitor whether similar DNS alerts recur"],
            "forbidden_claims": common_forbidden,
        },
        "dns_tunneling": {
            "required_facts": ["DNS Tunneling", "long subdomain", "DNS-related suspicious"],
            "required_actions": ["Review DNS server", "Check whether the source and destination", "Monitor whether similar DNS alerts recur"],
            "forbidden_claims": common_forbidden,
        },
        "dns_amplification": {
            "required_facts": ["DNS Amplification", "abnormal response volume", "DNS-related suspicious"],
            "required_actions": ["Review DNS server", "Check whether the source and destination", "Monitor whether similar DNS alerts recur"],
            "forbidden_claims": common_forbidden,
        },
        "authentication": {
            "required_facts": ["authentication failed", "brute-force", "repeated authentication failure"],
            "required_actions": ["Check whether any login attempt succeeded", "Review the affected account", "Apply rate limiting"],
            "forbidden_claims": common_forbidden,
        },
        "file_integrity": {
            "required_facts": ["Integrity checksum changed", "unauthorized file modification", "File integrity"],
            "required_actions": ["Compare the changed file", "Review the process", "Restore or quarantine"],
            "forbidden_claims": common_forbidden,
        },
    }
    return defaults.get(attack_type, {
        "required_facts": [attack_type],
        "required_actions": ["Review the original alert context"],
        "forbidden_claims": common_forbidden,
    })


def make_answer_key_from_alert_file(
    input_path: Path,
    output_path: Path,
    min_level: int = 7,
    group_window: int = 10,
    group_mode: str = "session",
    session_gap: Optional[int] = None,
) -> Dict[str, Any]:
    """Create a synthetic answer key from a JSONL alert file.

    This is useful for controlled sample-data evaluation. For final real-world
    evaluation, use an independently labeled answer key instead.
    """
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    raw_alerts = list(read_json_lines(input_path))
    normalized_alerts = [normalize_alert(item) for item in raw_alerts]
    filtered_alerts = [alert for alert in normalized_alerts if alert.rule_level >= min_level]
    expected_incidents = group_alerts(
        filtered_alerts,
        window_minutes=group_window,
        mode=group_mode,
        session_gap_minutes=session_gap,
    )

    answer_items = []
    for index, incident in enumerate(expected_incidents, start=1):
        attack_type = incident_type_from_incident(incident)
        requirements = attack_type_requirements(attack_type)
        answer_items.append({
            "answer_id": f"GT-{index:04d}",
            "attack_type": attack_type,
            "source_ip": incident.source_ips[0] if incident.source_ips else None,
            "destination_ip": incident.destination_ips[0] if incident.destination_ips else None,
            "start_time": incident.start_time.isoformat(),
            "end_time": incident.end_time.isoformat(),
            "expected_alert_count": incident.alert_count,
            "source_alert_ids": [alert.alert_id for alert in incident.alerts],
            "required_facts": requirements["required_facts"],
            "required_actions": requirements["required_actions"],
            "forbidden_claims": requirements["forbidden_claims"],
        })

    answer_key = {
        "meta": {
            "schema_version": "1.0",
            "generated_from": str(input_path),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "min_level": min_level,
            "group_mode": group_mode,
            "group_window_minutes": group_window,
            "session_gap_minutes": session_gap or group_window,
            "note": "Synthetic answer key. Use independent analyst labels for final real-world evaluation.",
        },
        "incidents": answer_items,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(answer_key, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[OK] Answer key written to {output_path} ({len(answer_items)} incidents)")
    return {"answer_key_path": str(output_path), "answer_incidents": len(answer_items)}


def load_answer_key(path: Path) -> Dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("incidents"), list):
        raise ValueError("Answer key must be a JSON object with an 'incidents' list.")
    return data


def interval_overlap_seconds(
    start_a: datetime,
    end_a: datetime,
    start_b: datetime,
    end_b: datetime,
    tolerance_minutes: int = 0,
) -> float:
    tolerance = timedelta(minutes=max(tolerance_minutes, 0))
    start_a = start_a - tolerance
    end_a = end_a + tolerance
    latest_start = max(start_a, start_b)
    earliest_end = min(end_a, end_b)
    delta = (earliest_end - latest_start).total_seconds()
    if delta > 0:
        return delta
    if start_a <= start_b <= end_a or start_a <= end_b <= end_a:
        return 1.0
    return 0.0


def answer_incident_matches(
    answer: Dict[str, Any],
    incident: Incident,
    time_tolerance_minutes: int = 0,
) -> Tuple[bool, float, List[str]]:
    reasons: List[str] = []
    score = 0.0

    answer_type = normalize_attack_type(answer.get("attack_type"))
    generated_type = incident_type_from_incident(incident)
    if answer_type != generated_type:
        return False, 0.0, [f"type_mismatch:{answer_type}!={generated_type}"]
    score += 10.0
    reasons.append("type_match")

    source_ip = answer.get("source_ip")
    if source_ip:
        if source_ip not in incident.source_ips:
            return False, 0.0, ["source_ip_mismatch"]
        score += 3.0
        reasons.append("source_ip_match")

    destination_ip = answer.get("destination_ip")
    if destination_ip:
        if destination_ip not in incident.destination_ips:
            return False, 0.0, ["destination_ip_mismatch"]
        score += 3.0
        reasons.append("destination_ip_match")

    answer_start = parse_answer_time(answer.get("start_time"))
    answer_end = parse_answer_time(answer.get("end_time"))
    if answer_start and answer_end:
        overlap = interval_overlap_seconds(
            answer_start,
            answer_end,
            incident.start_time,
            incident.end_time,
            tolerance_minutes=time_tolerance_minutes,
        )
        if overlap <= 0:
            return False, 0.0, ["time_window_mismatch"]
        score += min(overlap / 60.0, 10.0)
        reasons.append("time_overlap")

    expected_alert_count = answer.get("expected_alert_count")
    if isinstance(expected_alert_count, int) and expected_alert_count > 0:
        count_penalty = abs(expected_alert_count - incident.alert_count) / max(expected_alert_count, incident.alert_count)
        score += max(0.0, 2.0 * (1.0 - count_penalty))
        reasons.append("alert_count_compared")

    return True, score, reasons


def text_contains_requirement(text: str, requirement: Any) -> bool:
    lowered = text.lower()
    if isinstance(requirement, list):
        return any(str(item).lower() in lowered for item in requirement)
    return str(requirement).lower() in lowered


def count_requirements_found(text: str, requirements: List[Any]) -> Tuple[int, List[Any], List[Any]]:
    found: List[Any] = []
    missing: List[Any] = []
    for requirement in requirements:
        if text_contains_requirement(text, requirement):
            found.append(requirement)
        else:
            missing.append(requirement)
    return len(found), found, missing


def extract_recommended_actions(report_text: str) -> List[str]:
    lines = report_text.splitlines()
    in_actions = False
    actions: List[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped.lower().startswith("## 6. recommended actions") or stripped.startswith("## 6. 권장 대응"):
            in_actions = True
            continue
        if in_actions and stripped.startswith("## "):
            break
        dot_index = stripped.find(".")
        if in_actions and dot_index > 0 and stripped[:dot_index].isdigit():
            actions.append(stripped[dot_index + 1:].strip())
    return actions


def evaluate_report_quality_for_match(
    answer: Dict[str, Any],
    incident_result: Dict[str, Any],
) -> Dict[str, Any]:
    report_text = str(incident_result.get("report", {}).get("content") or "")
    required_facts = answer.get("required_facts") or []
    required_actions = answer.get("required_actions") or []
    forbidden_claims = answer.get("forbidden_claims") or []

    fact_found_count, facts_found, facts_missing = count_requirements_found(report_text, required_facts)
    action_found_count, actions_found, actions_missing = count_requirements_found(report_text, required_actions)
    forbidden_found_count, forbidden_found, _ = count_requirements_found(report_text, forbidden_claims)

    generated_actions = extract_recommended_actions(report_text)
    if generated_actions:
        relevant_generated_actions = 0
        for generated_action in generated_actions:
            generated_lower = generated_action.lower()
            for required in required_actions:
                required_lower = str(required).lower()
                if required_lower in generated_lower or generated_lower in required_lower:
                    relevant_generated_actions += 1
                    break
        action_precision = relevant_generated_actions / len(generated_actions)
    else:
        action_precision = 1.0 if not required_actions else 0.0

    sensitive_values = []
    for key in ["source_ip", "destination_ip", "user", "host", "file_path"]:
        value = answer.get(key)
        if value:
            sensitive_values.append(str(value))
    leaked_values = [value for value in sensitive_values if value and value in report_text]
    masking_success_rate = 1.0 if not sensitive_values else 1 - (len(leaked_values) / len(sensitive_values))

    information_recall = 1.0 if not required_facts else fact_found_count / len(required_facts)
    action_recall = 1.0 if not required_actions else action_found_count / len(required_actions)
    hallucination_rate = 0.0 if not forbidden_claims else forbidden_found_count / len(forbidden_claims)
    factual_precision = 1.0 if forbidden_found_count == 0 else fact_found_count / max(fact_found_count + forbidden_found_count, 1)

    return {
        "information_recall": round(information_recall, 6),
        "factual_precision": round(factual_precision, 6),
        "hallucination_rate": round(hallucination_rate, 6),
        "action_precision": round(action_precision, 6),
        "action_recall": round(action_recall, 6),
        "masking_success_rate": round(masking_success_rate, 6),
        "facts_found": facts_found,
        "facts_missing": facts_missing,
        "actions_found": actions_found,
        "actions_missing": actions_missing,
        "forbidden_claims_found": forbidden_found,
        "leaked_sensitive_values": leaked_values,
    }


def average_metric(items: List[Dict[str, Any]], key: str, default: float = 1.0) -> float:
    if not items:
        return default
    return round(sum(float(item.get(key, 0.0)) for item in items) / len(items), 6)


def evaluate_against_answer_key(
    answer_key: Dict[str, Any],
    generated_incidents: List[Incident],
    incident_results: List[Dict[str, Any]],
    time_tolerance_minutes: int = 0,
) -> Dict[str, Any]:
    answers = answer_key.get("incidents", [])

    candidate_pairs: List[Tuple[float, int, int, List[str]]] = []
    answer_to_candidates: Dict[int, List[int]] = defaultdict(list)
    incident_to_candidates: Dict[int, List[int]] = defaultdict(list)

    for answer_index, answer in enumerate(answers):
        for incident_index, incident in enumerate(generated_incidents):
            is_match, score, reasons = answer_incident_matches(
                answer,
                incident,
                time_tolerance_minutes=time_tolerance_minutes,
            )
            if is_match:
                candidate_pairs.append((score, answer_index, incident_index, reasons))
                answer_to_candidates[answer_index].append(incident_index)
                incident_to_candidates[incident_index].append(answer_index)

    candidate_pairs.sort(reverse=True, key=lambda item: item[0])
    matched_answers: Dict[int, int] = {}
    matched_incidents: Dict[int, int] = {}
    match_details: List[Dict[str, Any]] = []
    quality_items: List[Dict[str, Any]] = []

    for score, answer_index, incident_index, reasons in candidate_pairs:
        if answer_index in matched_answers or incident_index in matched_incidents:
            continue
        matched_answers[answer_index] = incident_index
        matched_incidents[incident_index] = answer_index
        answer = answers[answer_index]
        incident = generated_incidents[incident_index]
        quality = evaluate_report_quality_for_match(answer, incident_results[incident_index])
        quality_items.append(quality)
        match_details.append({
            "answer_id": answer.get("answer_id", f"answer_{answer_index}"),
            "generated_incident_id": incident.incident_id,
            "attack_type": incident_type_from_incident(incident),
            "score": round(score, 6),
            "match_reasons": reasons,
            "report_quality": quality,
        })

    true_positive = len(match_details)
    generated_count = len(generated_incidents)
    answer_count = len(answers)
    false_positive = generated_count - true_positive
    false_negative = answer_count - true_positive

    incident_precision = 1.0 if generated_count == 0 and answer_count == 0 else true_positive / max(generated_count, 1)
    incident_recall = 1.0 if answer_count == 0 else true_positive / answer_count
    incident_f1 = 0.0 if incident_precision + incident_recall == 0 else 2 * incident_precision * incident_recall / (incident_precision + incident_recall)

    overmerge_count = sum(1 for candidates in incident_to_candidates.values() if len(candidates) > 1)
    split_count = sum(1 for candidates in answer_to_candidates.values() if len(candidates) > 1)

    unmatched_answers = [answers[index].get("answer_id", f"answer_{index}") for index in range(answer_count) if index not in matched_answers]
    unmatched_generated = [generated_incidents[index].incident_id for index in range(generated_count) if index not in matched_incidents]

    return {
        "summary": {
            "answer_incidents": answer_count,
            "generated_incidents": generated_count,
            "true_positive": true_positive,
            "false_positive": false_positive,
            "false_negative": false_negative,
            "incident_precision": round(incident_precision, 6),
            "incident_recall": round(incident_recall, 6),
            "incident_f1": round(incident_f1, 6),
            "overmerge_count": overmerge_count,
            "overmerge_rate": round(overmerge_count / max(generated_count, 1), 6),
            "split_count": split_count,
            "split_rate": round(split_count / max(answer_count, 1), 6),
            "information_recall": average_metric(quality_items, "information_recall"),
            "factual_precision": average_metric(quality_items, "factual_precision"),
            "hallucination_rate": average_metric(quality_items, "hallucination_rate", default=0.0),
            "action_precision": average_metric(quality_items, "action_precision"),
            "action_recall": average_metric(quality_items, "action_recall"),
            "masking_success_rate": average_metric(quality_items, "masking_success_rate"),
        },
        "matches": match_details,
        "unmatched_answers": unmatched_answers,
        "unmatched_generated_incidents": unmatched_generated,
        "candidate_stats": {
            "answers_with_multiple_candidates": split_count,
            "generated_incidents_with_multiple_answer_candidates": overmerge_count,
        },
    }


def write_answer_key_evaluation(evaluation: Dict[str, Any], output_dir: Path) -> None:
    (output_dir / "evaluation_answer_key.json").write_text(
        json.dumps(evaluation, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


# =============================================================================
# Sample data
# =============================================================================


def sample_profile_counts(profile: str, multiplier: int) -> Dict[str, int]:
    if multiplier < 1:
        raise ValueError("--sample-multiplier must be greater than or equal to 1")

    profiles = {
        "small": {
            "dns_spoofing": 8,
            "dns_tunneling": 0,
            "dns_amplification": 0,
            "auth_failure": 4,
            "fim": 0,
            "low_level_noise": 0,
        },
        "large": {
            "dns_spoofing": 320,
            "dns_tunneling": 240,
            "dns_amplification": 180,
            "auth_failure": 160,
            "fim": 80,
            "low_level_noise": 120,
        },
    }
    if profile not in profiles:
        raise ValueError(f"Unknown sample profile: {profile}. Use 'small' or 'large'.")
    return {key: value * multiplier for key, value in profiles[profile].items()}


def make_sample_alerts(
    path: Path,
    profile: str = "small",
    multiplier: int = 1,
    shuffle_output: bool = False,
    shuffle_seed: Optional[int] = None,
) -> Dict[str, int]:
    """Create sample Source SIEM/Wazuh-style JSONL alerts."""
    path.parent.mkdir(parents=True, exist_ok=True)
    counts = sample_profile_counts(profile, multiplier)
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    samples: List[Dict[str, Any]] = []

    def append_alert(
        timestamp: datetime,
        alert_id: str,
        agent_id: str,
        agent_name: str,
        rule_id: str,
        level: int,
        description: str,
        groups: List[str],
        mitre_ids: List[str],
        srcip: str,
        dstip: str,
        location: str,
        extra_data: Optional[Dict[str, Any]] = None,
    ) -> None:
        data: Dict[str, Any] = {"srcip": srcip, "dstip": dstip}
        if extra_data:
            data.update(extra_data)
        samples.append({
            "timestamp": timestamp.isoformat(),
            "id": alert_id,
            "agent": {"id": agent_id, "name": agent_name, "ip": dstip},
            "rule": {
                "id": rule_id,
                "level": level,
                "description": description,
                "groups": groups,
                "mitre": {"id": mitre_ids},
            },
            "data": data,
            "location": location,
        })

    for index in range(counts["dns_spoofing"]):
        incident_no = index // 8
        offset_seconds = incident_no * 900 + (index % 8) * 20
        src = f"192.168.10.{5 + incident_no % 20}"
        dst = f"192.168.20.{10 + incident_no % 20}"
        append_alert(
            timestamp=now + timedelta(seconds=offset_seconds),
            alert_id=f"sample-dns-spoof-{index}",
            agent_id="001",
            agent_name="dns-sensor-01",
            rule_id="100500",
            level=10,
            description="DNS Spoofing Attempt: TXID Mismatch",
            groups=["dns", "ids", "suspicious"],
            mitre_ids=["T1584"],
            srcip=src,
            dstip=dst,
            location="/var/log/suricata/eve.json",
            extra_data={"dns": {"expected_txid": "0x12A4", "got_txid": f"0x{(0x5000 + index) % 65535:04X}"}},
        )

    for index in range(counts["dns_tunneling"]):
        incident_no = index // 12
        offset_seconds = 36_000 + incident_no * 900 + (index % 12) * 15
        src = f"10.10.1.{10 + incident_no % 30}"
        dst = "8.8.8.8"
        suspicious_domain = f"{hashlib.sha1(str(index).encode()).hexdigest()[:20]}.tunnel.example.test"
        append_alert(
            timestamp=now + timedelta(seconds=offset_seconds),
            alert_id=f"sample-dns-tunnel-{index}",
            agent_id="003",
            agent_name="dns-sensor-02",
            rule_id="100510",
            level=9,
            description="Suspicious DNS Tunneling Pattern: long subdomain query",
            groups=["dns", "tunneling", "ids"],
            mitre_ids=["T1071.004"],
            srcip=src,
            dstip=dst,
            location="/var/log/suricata/eve.json",
            extra_data={"dns": {"query": suspicious_domain, "qtype": "TXT"}},
        )

    for index in range(counts["dns_amplification"]):
        incident_no = index // 15
        offset_seconds = 72_000 + incident_no * 900 + (index % 15) * 10
        src = f"198.51.100.{20 + incident_no % 50}"
        dst = f"192.168.30.{10 + incident_no % 10}"
        append_alert(
            timestamp=now + timedelta(seconds=offset_seconds),
            alert_id=f"sample-dns-amplification-{index}",
            agent_id="004",
            agent_name="edge-dns-monitor-01",
            rule_id="100520",
            level=11,
            description="DNS Amplification Suspicion: abnormal response volume",
            groups=["dns", "amplification", "ids"],
            mitre_ids=["T1498"],
            srcip=src,
            dstip=dst,
            location="/var/log/suricata/eve.json",
            extra_data={"dns": {"qtype": "ANY", "response_size": 4096 + index % 1000}},
        )

    for index in range(counts["auth_failure"]):
        incident_no = index // 8
        offset_seconds = 108_000 + incident_no * 900 + (index % 8) * 30
        src = f"203.0.113.{40 + incident_no % 40}"
        dst = f"192.168.40.{10 + incident_no % 10}"
        append_alert(
            timestamp=now + timedelta(seconds=offset_seconds),
            alert_id=f"sample-auth-{index}",
            agent_id="002",
            agent_name="linux-server-01",
            rule_id="5710",
            level=8,
            description="sshd: authentication failed.",
            groups=["authentication_failed", "sshd"],
            mitre_ids=["T1110"],
            srcip=src,
            dstip=dst,
            location="/var/log/auth.log",
            extra_data={"user": "admin"},
        )

    for index in range(counts["fim"]):
        incident_no = index // 4
        offset_seconds = 144_000 + incident_no * 900 + (index % 4) * 60
        append_alert(
            timestamp=now + timedelta(seconds=offset_seconds),
            alert_id=f"sample-fim-{index}",
            agent_id="005",
            agent_name="web-server-01",
            rule_id="550",
            level=7,
            description="Integrity checksum changed.",
            groups=["fim", "file_integrity"],
            mitre_ids=["T1070"],
            srcip="192.168.50.10",
            dstip="192.168.50.20",
            location="/var/ossec/logs/ossec.log",
            extra_data={"file": "/var/www/html/index.php"},
        )

    for index in range(counts["low_level_noise"]):
        append_alert(
            timestamp=now + timedelta(seconds=180_000 + index * 5),
            alert_id=f"sample-low-noise-{index}",
            agent_id="006",
            agent_name="workstation-01",
            rule_id="100",
            level=3,
            description="Low severity system event.",
            groups=["syslog"],
            mitre_ids=[],
            srcip=f"192.168.60.{index % 200 + 1}",
            dstip="192.168.60.254",
            location="/var/log/syslog",
        )

    samples = sorted(samples, key=lambda item: item["timestamp"])
    if shuffle_output:
        rng = random.Random(shuffle_seed)
        rng.shuffle(samples)

    with path.open("w", encoding="utf-8") as file_obj:
        for item in samples:
            file_obj.write(json.dumps(item, ensure_ascii=False) + "\n")

    summary = {
        "profile": profile,
        "multiplier": multiplier,
        "total": len(samples),
        "shuffled": shuffle_output,
        "shuffle_seed": shuffle_seed,
        **counts,
    }
    print(f"[OK] Sample alerts written to {path} ({len(samples)} alerts)")
    return summary


# =============================================================================
# Pipeline
# =============================================================================


def process_alert_file(
    input_path: Path,
    output_dir: Path,
    min_level: int = 7,
    group_window: int = 10,
    group_mode: str = "session",
    session_gap: Optional[int] = None,
    use_llm: bool = False,
    llm_model: str = "gpt-4o-mini",
    report_format: str = "json",
    include_report_text: bool = True,
    answer_key_path: Optional[Path] = None,
    eval_time_tolerance: int = 0,
    case_window: int = 60,
    case_mode: str = "type_time",
) -> Dict[str, Any]:
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    if group_window <= 0:
        raise ValueError("--group-window must be greater than 0")
    if group_mode not in {"session", "bucket"}:
        raise ValueError("--group-mode must be one of: session, bucket")
    if session_gap is not None and session_gap <= 0:
        raise ValueError("--session-gap must be greater than 0")
    if report_format not in {"json", "markdown", "both"}:
        raise ValueError("--report-format must be one of: json, markdown, both")
    if case_window <= 0:
        raise ValueError("--case-window must be greater than 0")
    if case_mode not in {"none", "type_time", "type_asset_time"}:
        raise ValueError("--case-mode must be one of: none, type_time, type_asset_time")

    output_dir.mkdir(parents=True, exist_ok=True)

    raw_alerts = list(read_json_lines(input_path))
    normalized_alerts = [normalize_alert(item) for item in raw_alerts]
    filtered_alerts = [alert for alert in normalized_alerts if alert.rule_level >= min_level]
    incidents = group_alerts(
        filtered_alerts,
        window_minutes=group_window,
        mode=group_mode,
        session_gap_minutes=session_gap,
    )

    masker = PrivacyMasker()
    index_lines = ["# Generated Incident Reports", ""]
    incident_results: List[Dict[str, Any]] = []

    for incident in incidents:
        masked_incident = masker.mask_incident(incident)
        report_markdown = local_report(masked_incident)

        if use_llm:
            import asyncio
            report_markdown = asyncio.run(llm_report(masked_incident, llm_model))

        incident_json = {
            "incident": masked_incident,
            "report": {
                "format": "markdown",
                "content": report_markdown if include_report_text else None,
            },
            "source_alert_ids": [alert.alert_id for alert in incident.alerts],
        }

        json_path = output_dir / f"{incident.incident_id}.json"
        json_path.write_text(json.dumps(incident_json, ensure_ascii=False, indent=2), encoding="utf-8")

        report_path = output_dir / f"{incident.incident_id}.md"
        if report_format in {"markdown", "both"}:
            report_path.write_text(report_markdown, encoding="utf-8")
            index_lines.append(
                f"- [{incident.incident_id}]({report_path.name}) — {incident.title} — {severity_from_score(incident.risk_score)}"
            )
        else:
            index_lines.append(
                f"- {incident.incident_id} — {incident.title} — {severity_from_score(incident.risk_score)}"
            )

        incident_results.append(incident_json)

    case_summary = build_case_summary(
        incidents,
        masker=masker,
        case_window_minutes=case_window,
        case_mode=case_mode,
    )
    compression_ratio = calculate_compression_ratio(len(filtered_alerts), len(incidents))
    results = {
        "meta": {
            "input_path": str(input_path),
            "output_dir": str(output_dir),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "min_level": min_level,
            "group_window_minutes": group_window,
            "group_mode": group_mode,
            "session_gap_minutes": session_gap or group_window,
            "report_format": report_format,
            "llm_used": use_llm,
            "llm_model": llm_model if use_llm else None,
            "answer_key_path": str(answer_key_path) if answer_key_path else None,
            "case_window_minutes": case_window,
            "case_mode": case_mode,
        },
        "summary": {
            "raw_alerts": len(raw_alerts),
            "filtered_alerts": len(filtered_alerts),
            "incidents": len(incidents),
            "compression_ratio": compression_ratio,
        },
        "summary_by_type": build_summary_by_type(filtered_alerts, incidents),
        "case_summary": case_summary,
        "incidents": incident_results,
    }

    if answer_key_path is not None:
        answer_key = load_answer_key(answer_key_path)
        answer_key_evaluation = evaluate_against_answer_key(
            answer_key,
            generated_incidents=incidents,
            incident_results=incident_results,
            time_tolerance_minutes=eval_time_tolerance,
        )
        results["answer_key_evaluation"] = answer_key_evaluation
        write_answer_key_evaluation(answer_key_evaluation, output_dir)

    write_results_json(results, output_dir)
    write_evaluation_summary(alert_count=len(filtered_alerts), incident_count=len(incidents), output_dir=output_dir)

    if report_format in {"markdown", "both"}:
        (output_dir / "index.md").write_text("\n".join(index_lines) + "\n", encoding="utf-8")

    return results


def run_demo(
    output_dir: Path,
    min_level: int,
    group_window: int,
    group_mode: str,
    session_gap: Optional[int],
    sample_profile: str,
    sample_multiplier: int,
    report_format: str,
    shuffle_sample: bool = False,
    shuffle_seed: Optional[int] = None,
    case_window: int = 60,
    case_mode: str = "type_time",
) -> Dict[str, Any]:
    """Run demo mode by generating sample alerts and processing them immediately."""
    sample_path = output_dir / f"sample_alerts_{sample_profile}.jsonl"
    sample_summary = make_sample_alerts(
        sample_path,
        profile=sample_profile,
        multiplier=sample_multiplier,
        shuffle_output=shuffle_sample,
        shuffle_seed=shuffle_seed,
    )
    answer_key_path = output_dir / f"sample_answer_key_{sample_profile}.json"
    make_answer_key_from_alert_file(
        input_path=sample_path,
        output_path=answer_key_path,
        min_level=min_level,
        group_window=group_window,
        group_mode="session",
        session_gap=None,
    )
    results = process_alert_file(
        input_path=sample_path,
        output_dir=output_dir,
        min_level=min_level,
        group_window=group_window,
        group_mode=group_mode,
        session_gap=session_gap,
        use_llm=False,
        report_format=report_format,
        answer_key_path=answer_key_path,
        case_window=case_window,
        case_mode=case_mode,
    )
    results["meta"]["demo_mode"] = True
    results["meta"]["sample_summary"] = sample_summary
    write_results_json(results, output_dir)
    return results


# =============================================================================
# Tests
# =============================================================================


def run_self_tests() -> None:
    """Run built-in tests without external dependencies."""
    temp_dir = Path(tempfile.mkdtemp(prefix="wazuh_llm_reporter_test_"))
    try:
        # ------------------------------------------------------------------
        # Small sample generation and parsing
        # ------------------------------------------------------------------
        sample_path = temp_dir / "sample_alerts.jsonl"
        reports_dir = temp_dir / "reports"
        sample_summary = make_sample_alerts(sample_path, profile="small")
        assert sample_summary["total"] == 12, f"Expected 12 sample alerts, got {sample_summary['total']}"

        raw = list(read_json_lines(sample_path))
        assert len(raw) == 12, f"Expected 12 sample alerts, got {len(raw)}"

        normalized = [normalize_alert(item) for item in raw]
        assert all(isinstance(alert.rule_level, int) for alert in normalized), "rule_level should be int"
        assert normalized[0].source_ip == "192.168.10.5", "source IP normalization failed"

        filtered = [alert for alert in normalized if alert.rule_level >= 7]
        incidents = group_alerts(filtered, window_minutes=10, mode="session")
        assert len(incidents) == 2, f"Expected 2 grouped incidents, got {len(incidents)}"
        assert max(incident.alert_count for incident in incidents) == 8, "DNS sample should group 8 alerts"

        # ------------------------------------------------------------------
        # Privacy masking
        # ------------------------------------------------------------------
        masker = PrivacyMasker()
        masked = masker.mask_incident(incidents[0])
        masked_text = json.dumps(masked, ensure_ascii=False)
        assert "192.168." not in masked_text, "Private IP should be masked"
        assert "dns-sensor-01" not in masked_text, "Host name should be masked"

        # ------------------------------------------------------------------
        # Pipeline with both JSON and Markdown output
        # ------------------------------------------------------------------
        results = process_alert_file(
            sample_path,
            reports_dir,
            min_level=7,
            group_window=10,
            group_mode="session",
            report_format="both",
        )
        assert results["summary"]["raw_alerts"] == 12, "Pipeline raw alert count mismatch"
        assert results["summary"]["filtered_alerts"] == 12, "Pipeline filtered alert count mismatch"
        assert results["summary"]["incidents"] == 2, "Pipeline incident count mismatch"
        assert results["meta"]["llm_model"] is None, "llm_model should be null when LLM is disabled"
        assert (reports_dir / "index.md").exists(), "index.md should be generated for markdown/both mode"
        assert (reports_dir / "evaluation_summary.md").exists(), "evaluation_summary.md should be generated"
        assert (reports_dir / "results.json").exists(), "results.json should be generated"

        loaded_results = json.loads((reports_dir / "results.json").read_text(encoding="utf-8"))
        assert "summary" in loaded_results and "incidents" in loaded_results, "results.json schema is invalid"
        assert loaded_results["meta"]["llm_model"] is None, "results.json should contain llm_model null when disabled"

        # ------------------------------------------------------------------
        # Empty file handling
        # ------------------------------------------------------------------
        empty_path = temp_dir / "empty.jsonl"
        empty_path.write_text("", encoding="utf-8")
        empty_reports = temp_dir / "empty_reports"
        empty_results = process_alert_file(empty_path, empty_reports, min_level=7, group_window=10, report_format="json")
        assert empty_results["summary"] == {
            "raw_alerts": 0,
            "filtered_alerts": 0,
            "incidents": 0,
            "compression_ratio": 0.0,
        }, "Empty input handling failed"
        assert (empty_reports / "results.json").exists(), "results.json should be generated for empty input"
        assert not (empty_reports / "index.md").exists(), "index.md should not be generated in json-only mode"

        # ------------------------------------------------------------------
        # Invalid JSON lines should not crash the parser
        # ------------------------------------------------------------------
        bad_path = temp_dir / "bad.jsonl"
        bad_path.write_text('{"ok": true}not-json[1, 2, 3]', encoding="utf-8")
        bad_raw = list(read_json_lines(bad_path))
        assert len(bad_raw) == 1, "Invalid and non-object JSON lines should be skipped"

        # ------------------------------------------------------------------
        # Large sample and improved session grouping
        # ------------------------------------------------------------------
        large_path = temp_dir / "large_sample.jsonl"
        large_summary = make_sample_alerts(large_path, profile="large")
        assert large_summary["total"] == 1100, f"Large sample should create 1100 alerts, got {large_summary['total']}"

        shuffled_path = temp_dir / "large_sample_shuffled.jsonl"
        shuffled_summary = make_sample_alerts(shuffled_path, profile="large", shuffle_output=True, shuffle_seed=42)
        assert shuffled_summary["total"] == 1100, "Shuffled large sample should preserve alert count"
        shuffled_raw = list(read_json_lines(shuffled_path))
        shuffled_timestamps = [item["timestamp"] for item in shuffled_raw]
        assert shuffled_timestamps != sorted(shuffled_timestamps), "Shuffled sample should not remain timestamp-sorted"

        answer_key_path = temp_dir / "answer_key_large.json"
        answer_summary = make_answer_key_from_alert_file(
            input_path=large_path,
            output_path=answer_key_path,
            min_level=7,
            group_window=10,
            group_mode="session",
        )
        assert answer_summary["answer_incidents"] == 112, "Synthetic answer key should contain 112 incidents"

        large_results = process_alert_file(
            large_path,
            temp_dir / "large_reports",
            min_level=7,
            group_window=10,
            group_mode="session",
            report_format="json",
            answer_key_path=answer_key_path,
        )
        assert large_results["summary"]["raw_alerts"] == 1100, "Large pipeline raw alert count mismatch"
        assert large_results["summary"]["filtered_alerts"] == 980, "Large pipeline filtered alert count mismatch"
        assert large_results["summary"]["incidents"] == 112, (
            f"Session grouping should produce 112 incidents, got {large_results['summary']['incidents']}"
        )
        assert large_results["summary_by_type"]["dns_spoofing"]["incidents"] == 40, "DNS spoofing session count mismatch"
        assert large_results["summary_by_type"]["dns_tunneling"]["incidents"] == 20, "DNS tunneling session count mismatch"
        assert large_results["summary_by_type"]["dns_amplification"]["incidents"] == 12, "DNS amplification session count mismatch"
        assert large_results["summary_by_type"]["authentication"]["incidents"] == 20, "Authentication session count mismatch"
        assert large_results["summary_by_type"]["file_integrity"]["incidents"] == 20, "FIM session count mismatch"
        assert "case_summary" in large_results, "Case summary should be included in results"
        assert large_results["case_summary"]["case_count"] < large_results["summary"]["incidents"], "Case grouping should reduce incident count"
        assert large_results["case_summary"]["incident_to_case_compression_ratio"] > 0.0, "Case compression should be positive"

        case_180_results = process_alert_file(
            large_path,
            temp_dir / "large_reports_case_180",
            min_level=7,
            group_window=10,
            group_mode="session",
            report_format="json",
            case_window=180,
            case_mode="type_time",
        )
        assert case_180_results["case_summary"]["case_count"] < large_results["case_summary"]["case_count"], (
            "A 180-minute case window should produce fewer cases than the default 60-minute window"
        )
        assert (temp_dir / "large_reports" / "results.json").exists(), "Large run should create results.json"
        assert (temp_dir / "large_reports" / "evaluation_answer_key.json").exists(), "Answer-key evaluation JSON should be generated"
        eval_summary = large_results["answer_key_evaluation"]["summary"]
        assert eval_summary["incident_precision"] == 1.0, "Incident precision should be perfect on synthetic answer key"
        assert eval_summary["incident_recall"] == 1.0, "Incident recall should be perfect on synthetic answer key"
        assert eval_summary["split_rate"] == 0.0, "Session grouping should not split synthetic answer incidents"
        assert eval_summary["overmerge_rate"] == 0.0, "Session grouping should not over-merge synthetic answer incidents"
        assert eval_summary["masking_success_rate"] == 1.0, "Masked report should not leak answer-key IPs"

        # Bucket grouping is retained for comparison and should not outperform
        # session grouping on this synthetic data.
        bucket_results = process_alert_file(
            large_path,
            temp_dir / "bucket_reports",
            min_level=7,
            group_window=10,
            group_mode="bucket",
            report_format="json",
        )
        assert bucket_results["summary"]["incidents"] >= large_results["summary"]["incidents"], (
            "Bucket grouping should not produce fewer incidents than session grouping for this sample"
        )

        # ------------------------------------------------------------------
        # Demo mode
        # ------------------------------------------------------------------
        demo_output = temp_dir / "demo_reports"
        demo_results = run_demo(
            output_dir=demo_output,
            min_level=7,
            group_window=10,
            group_mode="session",
            session_gap=None,
            sample_profile="large",
            sample_multiplier=1,
            report_format="json",
            shuffle_sample=True,
            shuffle_seed=42,
        )
        assert demo_results["meta"]["demo_mode"] is True, "Demo mode metadata should be present"
        assert (demo_output / "sample_alerts_large.jsonl").exists(), "Demo mode should create large sample alerts"
        assert (demo_output / "results.json").exists(), "Demo mode should create JSON result"
        assert (demo_output / "sample_answer_key_large.json").exists(), "Demo mode should create synthetic answer key"
        assert "answer_key_evaluation" in demo_results, "Demo mode should include answer-key evaluation"

        # ------------------------------------------------------------------
        # CLI defaults
        # ------------------------------------------------------------------
        parser = build_parser()
        no_arg_args = parser.parse_args([])
        assert no_arg_args.input is None, "No-argument parse should keep input as None"
        assert no_arg_args.sample_profile == "large", "CLI default sample profile should be large"
        assert no_arg_args.group_mode == "session", "CLI default grouping mode should be session"

        print("[OK] All self-tests passed.")
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


# =============================================================================
# CLI
# =============================================================================


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Source SIEM/Wazuh LLM Reporter MVP",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog=(
            "Examples:"
            "  python wazuh_llm_reporter_mvp.py --make-sample sample_alerts_large.jsonl"
            "  python wazuh_llm_reporter_mvp.py --input sample_alerts_large.jsonl --output reports --report-format json --print-json"
            "  python wazuh_llm_reporter_mvp.py --input sample_alerts_large.jsonl --output reports_bucket --group-mode bucket --group-window 10"
            "  python wazuh_llm_reporter_mvp.py --make-sample sample_small.jsonl --sample-profile small"
            "  python wazuh_llm_reporter_mvp.py --self-test"
        ),
    )
    parser.add_argument("--input", type=Path, help="Path to Wazuh alerts.json or JSONL sample file")
    parser.add_argument("--output", type=Path, default=Path("reports"), help="Output directory")
    parser.add_argument("--min-level", type=int, default=7, help="Minimum rule level to include")
    parser.add_argument(
        "--group-window",
        type=int,
        default=10,
        help="Fixed bucket window in minutes, or default session gap if --session-gap is omitted",
    )
    parser.add_argument(
        "--group-mode",
        choices=["session", "bucket"],
        default="session",
        help="Incident grouping mode. session is recommended; bucket keeps earlier fixed-window behavior",
    )
    parser.add_argument(
        "--session-gap",
        type=int,
        default=None,
        help="Maximum minutes between related alerts in session grouping. Defaults to --group-window",
    )
    parser.add_argument("--use-llm", action="store_true", help="Use OpenAI API for report generation")
    parser.add_argument("--llm-model", default=os.environ.get("LLM_MODEL", "gpt-4o-mini"), help="LLM model name")
    parser.add_argument("--make-sample", type=Path, help="Create sample JSONL alerts and exit")
    parser.add_argument("--make-answer-key", type=Path, help="Create synthetic answer key JSON from --input or --make-sample data")
    parser.add_argument("--answer-key", type=Path, help="Path to answer key JSON for quantitative evaluation")
    parser.add_argument("--eval-time-tolerance", type=int, default=0, help="Allowed time-window tolerance in minutes for answer-key matching")
    parser.add_argument("--case-window", type=int, default=60, help="Time window in minutes for second-stage case grouping")
    parser.add_argument(
        "--case-mode",
        choices=["none", "type_time", "type_asset_time"],
        default="type_time",
        help="Second-stage case grouping mode. type_time reduces incidents into attack-type/time cases.",
    )
    parser.add_argument(
        "--sample-profile",
        choices=["small", "large"],
        default="large",
        help="Sample profile for --make-sample or demo mode",
    )
    parser.add_argument("--sample-multiplier", type=int, default=1, help="Multiply generated sample counts")
    parser.add_argument("--shuffle-sample", action="store_true", help="Shuffle generated sample JSONL line order instead of keeping timestamp order")
    parser.add_argument("--shuffle-seed", type=int, default=None, help="Optional random seed for reproducible sample shuffling")
    parser.add_argument(
        "--report-format",
        choices=["json", "markdown", "both"],
        default="json",
        help="Output report format",
    )
    parser.add_argument("--print-json", action="store_true", help="Print final results JSON to stdout")
    parser.add_argument("--self-test", action="store_true", help="Run built-in tests and exit")
    parser.add_argument(
        "--require-input",
        action="store_true",
        help="Require --input for production runs. Without this flag, no --input runs demo mode.",
    )
    return parser


def print_text_summary(results: Dict[str, Any], output_dir: Path) -> None:
    summary = results["summary"]
    print(f"[OK] Raw alerts read: {summary['raw_alerts']}")
    print(f"[OK] Alerts after min-level filter: {summary['filtered_alerts']}")
    print(f"[OK] Incidents generated: {summary['incidents']}")
    print(f"[OK] Compression ratio: {summary['compression_ratio']:.2%}")
    print(f"[OK] JSON result written to: {(output_dir / 'results.json').resolve()}")

    summary_by_type = results.get("summary_by_type", {})
    if summary_by_type:
        print("[OK] Summary by type:")
        for incident_type, stats in summary_by_type.items():
            print(
                f"     - {incident_type}: "
                f"alerts={stats['alerts']}, "
                f"incidents={stats['incidents']}, "
                f"compression={stats['compression_ratio']:.2%}"
            )

    case_summary = results.get("case_summary")
    if case_summary:
        print("[OK] Case summary:")
        print(f"     - case_mode={case_summary['case_mode']}")
        print(f"     - case_count={case_summary['case_count']}")
        print(f"     - incident_to_case_compression={case_summary['incident_to_case_compression_ratio']:.2%}")
        for attack_type, case_count in case_summary.get("case_count_by_type", {}).items():
            print(f"     - {attack_type}: cases={case_count}")

    answer_eval = results.get("answer_key_evaluation")
    if answer_eval:
        eval_summary = answer_eval["summary"]
        print("[OK] Answer-key evaluation:")
        print(f"     - incident_precision={eval_summary['incident_precision']:.2%}")
        print(f"     - incident_recall={eval_summary['incident_recall']:.2%}")
        print(f"     - incident_f1={eval_summary['incident_f1']:.2%}")
        print(f"     - information_recall={eval_summary['information_recall']:.2%}")
        print(f"     - factual_precision={eval_summary['factual_precision']:.2%}")
        print(f"     - hallucination_rate={eval_summary['hallucination_rate']:.2%}")
        print(f"     - action_precision={eval_summary['action_precision']:.2%}")
        print(f"     - action_recall={eval_summary['action_recall']:.2%}")
        print(f"     - masking_success_rate={eval_summary['masking_success_rate']:.2%}")


def run_pipeline(args: argparse.Namespace) -> None:
    if args.self_test:
        run_self_tests()
        return

    try:
        if args.make_sample:
            sample_summary = make_sample_alerts(
                args.make_sample,
                profile=args.sample_profile,
                multiplier=args.sample_multiplier,
                shuffle_output=args.shuffle_sample,
                shuffle_seed=args.shuffle_seed,
            )
            output_payload: Dict[str, Any] = {"sample_summary": sample_summary}
            if args.make_answer_key:
                answer_summary = make_answer_key_from_alert_file(
                    input_path=args.make_sample,
                    output_path=args.make_answer_key,
                    min_level=args.min_level,
                    group_window=args.group_window,
                    group_mode=args.group_mode,
                    session_gap=args.session_gap,
                )
                output_payload["answer_key_summary"] = answer_summary
            if args.print_json:
                print(json.dumps(output_payload, ensure_ascii=False, indent=2))
            return

        if args.make_answer_key:
            if args.input is None:
                error_payload = {
                    "error": "--input is required when --make-answer-key is used without --make-sample.",
                    "example": "python wazuh_llm_reporter_mvp.py --input sample_alerts_large.jsonl --make-answer-key answer_key_large.json",
                }
                if args.print_json:
                    print(json.dumps(error_payload, ensure_ascii=False, indent=2))
                else:
                    print(f"[ERROR] {error_payload['error']}", file=sys.stderr)
                    print(f"[HELP] {error_payload['example']}", file=sys.stderr)
                return
            answer_summary = make_answer_key_from_alert_file(
                input_path=args.input,
                output_path=args.make_answer_key,
                min_level=args.min_level,
                group_window=args.group_window,
                group_mode=args.group_mode,
                session_gap=args.session_gap,
            )
            if args.print_json:
                print(json.dumps({"answer_key_summary": answer_summary}, ensure_ascii=False, indent=2))
            return

        if args.input is None:
            if args.require_input:
                error_payload = {
                    "error": "--input is required when --require-input is used.",
                    "example": "python wazuh_llm_reporter_mvp.py --input /path/to/alerts.json --output reports --min-level 7",
                }
                if args.print_json:
                    print(json.dumps(error_payload, ensure_ascii=False, indent=2))
                else:
                    print(f"[ERROR] {error_payload['error']}", file=sys.stderr)
                    print(f"[HELP] {error_payload['example']}", file=sys.stderr)
                return

            results = run_demo(
                output_dir=args.output,
                min_level=args.min_level,
                group_window=args.group_window,
                group_mode=args.group_mode,
                session_gap=args.session_gap,
                sample_profile=args.sample_profile,
                sample_multiplier=args.sample_multiplier,
                report_format=args.report_format,
                shuffle_sample=args.shuffle_sample,
                shuffle_seed=args.shuffle_seed,
                case_window=args.case_window,
                case_mode=args.case_mode,
            )
            if args.print_json:
                print(json.dumps(results, ensure_ascii=False, indent=2))
            else:
                print("[INFO] No --input was provided, so demo mode was executed.")
                print_text_summary(results, args.output)
                print("[NEXT] For a real Wazuh file, run:")
                print("       python wazuh_llm_reporter_mvp.py --input /var/ossec/logs/alerts/alerts.json --output reports --min-level 7")
            return

        results = process_alert_file(
            input_path=args.input,
            output_dir=args.output,
            min_level=args.min_level,
            group_window=args.group_window,
            group_mode=args.group_mode,
            session_gap=args.session_gap,
            use_llm=args.use_llm,
            llm_model=args.llm_model,
            report_format=args.report_format,
            answer_key_path=args.answer_key,
            eval_time_tolerance=args.eval_time_tolerance,
            case_window=args.case_window,
            case_mode=args.case_mode,
        )
        if args.print_json:
            print(json.dumps(results, ensure_ascii=False, indent=2))
        else:
            print_text_summary(results, args.output)

    except FileNotFoundError as exc:
        error_payload = {
            "error": str(exc),
            "help": [
                "Check the input path.",
                "Or create sample data first: python wazuh_llm_reporter_mvp.py --make-sample sample_alerts_large.jsonl",
            ],
        }
        if args.print_json:
            print(json.dumps(error_payload, ensure_ascii=False, indent=2))
        else:
            print(f"[ERROR] {error_payload['error']}", file=sys.stderr)
            for item in error_payload["help"]:
                print(f"[HELP] {item}", file=sys.stderr)
    except ValueError as exc:
        error_payload = {"error": str(exc)}
        if args.print_json:
            print(json.dumps(error_payload, ensure_ascii=False, indent=2))
        else:
            print(f"[ERROR] {exc}", file=sys.stderr)


def main(argv: Optional[List[str]] = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    run_pipeline(args)


if __name__ == "__main__":
    main()
