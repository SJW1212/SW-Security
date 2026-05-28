# Python 3.10+
# Dependency: standard library only
# Purpose: Generate Suricata/EVE-style security JSONL samples for local, SMB, and enterprise environments.

from __future__ import annotations

import argparse
import base64
import json
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple


@dataclass(frozen=True)
class EventTemplate:
    signature_id: int
    signature: str
    category: str
    severity: int
    proto: str
    dest_port: int
    payload_printable: str
    host_prefix: str
    interface: str


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def format_timestamp(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def random_ip(rng: random.Random, network_prefix: str, start: int = 2, end: int = 254) -> str:
    return f"{network_prefix}.{rng.randint(start, end)}"


def random_external_ip(rng: random.Random) -> str:
    # RFC 5737 documentation networks: safe for synthetic samples.
    ranges = ["192.0.2", "198.51.100", "203.0.113"]
    return random_ip(rng, rng.choice(ranges))


def random_port(rng: random.Random) -> int:
    return rng.randint(1024, 65535)


def choose_weighted_template(
    rng: random.Random,
    weighted_templates: List[Tuple[EventTemplate, float]],
) -> EventTemplate:
    total = sum(weight for _, weight in weighted_templates)
    pick = rng.uniform(0, total)
    cumulative = 0.0

    for template, weight in weighted_templates:
        cumulative += weight
        if pick <= cumulative:
            return template

    return weighted_templates[-1][0]


def build_event(
    *,
    timestamp: datetime,
    flow_id: int,
    src_ip: str,
    dest_ip: str,
    template: EventTemplate,
    rng: random.Random,
) -> Dict[str, Any]:
    return {
        "timestamp": format_timestamp(timestamp),
        "flow_id": flow_id,
        "in_iface": template.interface,
        "event_type": "alert",
        "src_ip": src_ip,
        "src_port": random_port(rng),
        "dest_ip": dest_ip,
        "dest_port": template.dest_port,
        "proto": template.proto,
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": template.signature_id,
            "rev": rng.randint(1, 5),
            "signature": template.signature,
            "category": template.category,
            "severity": template.severity,
        },
        "payload": b64(template.payload_printable),
        "payload_printable": template.payload_printable,
        "stream": rng.randint(0, 3),
        "host": f"{template.host_prefix}-{rng.randint(1, 4):02d}",
    }


LOCAL_TEMPLATES: List[Tuple[EventTemplate, float]] = [
    (EventTemplate(2000001, "LOCAL WEB_SERVER Suspicious HTTP Request to Local Service",
                   "Attempted Information Leak", 2, "TCP", 80, "GET /admin HTTP/1.1", "local-web", "Ethernet0"), 0.30),
    (EventTemplate(2000002, "LOCAL SSH Multiple Connection Attempts",
                   "Attempted Administrator Privilege Gain", 2, "TCP", 22, "ssh-connection-attempt", "local-ssh", "Ethernet0"), 0.25),
    (EventTemplate(2000003, "LOCAL DNS Query to External Resolver",
                   "Potential Corporate Privacy Violation", 3, "UDP", 53, "dns-query-example", "local-dns", "Ethernet0"), 0.25),
    (EventTemplate(2000004, "LOCAL SMB Connection Attempt to Windows Host",
                   "Attempted Information Leak", 2, "TCP", 445, "smb-session-start", "local-win", "Ethernet0"), 0.20),
]


SMB_TEMPLATES: List[Tuple[EventTemplate, float]] = [
    (EventTemplate(2019236, "ET WEB_SERVER Possible CVE-2014-6271 Attempt in HTTP Version Number",
                   "Attempted Administrator Privilege Gain", 1, "TCP", 80, "GET / HTTP/1.1", "smb-web", "eth0"), 0.25),
    (EventTemplate(2021001, "ET DNS Possible DNS Tunneling Long Domain Query",
                   "Potential Data Exfiltration", 2, "UDP", 53, "long-subdomain-dns-query", "smb-dns", "eth1"), 0.25),
    (EventTemplate(2021002, "ET POLICY SMB2 NT Create AndX Request For Executable File",
                   "Potentially Bad Traffic", 2, "TCP", 445, "smb2-file-create-exe", "smb-file", "eth1"), 0.20),
    (EventTemplate(2021003, "ET WEB_SERVER Suspicious URI SQL Injection Attempt",
                   "Web Application Attack", 1, "TCP", 443, "GET /product?id=1 or 1=1", "smb-web", "eth0"), 0.20),
    (EventTemplate(2021004, "ET POLICY RDP Connection Attempt From Internal Host",
                   "Attempted Administrator Privilege Gain", 2, "TCP", 3389, "rdp-connection-attempt", "smb-ad", "eth1"), 0.10),
]


ENTERPRISE_TEMPLATES: List[Tuple[EventTemplate, float]] = [
    (EventTemplate(2030001, "ET WEB_SERVER Possible Apache Struts Remote Code Execution Attempt",
                   "Web Application Attack", 1, "TCP", 443, "POST /struts2-showcase", "ent-dmz-web", "dmz0"), 0.18),
    (EventTemplate(2030002, "ET DNS Possible C2 Beaconing via Repeated DNS Queries",
                   "A Network Trojan was Detected", 1, "UDP", 53, "repeated-dns-beacon", "ent-dns", "corp0"), 0.20),
    (EventTemplate(2030003, "ET POLICY SMB Lateral Movement Tool Pattern Observed",
                   "Potentially Bad Traffic", 1, "TCP", 445, "smb-lateral-movement-pattern", "ent-file", "corp0"), 0.18),
    (EventTemplate(2030004, "ET POLICY Large Outbound HTTPS Transfer to Unclassified External Host",
                   "Potential Data Exfiltration", 2, "TCP", 443, "large-outbound-https-transfer", "ent-cloud-proxy", "cloud0"), 0.16),
    (EventTemplate(2030005, "ET POLICY LDAP Enumeration Activity Observed",
                   "Attempted Information Leak", 2, "TCP", 389, "ldap-query-enumeration", "ent-ad", "corp0"), 0.14),
    (EventTemplate(2030006, "ET SMTP Suspicious Attachment Delivery Attempt",
                   "Potentially Bad Traffic", 2, "TCP", 25, "smtp-attachment-delivery", "ent-mail", "dmz0"), 0.14),
]


def make_local_event(index: int, timestamp: datetime, rng: random.Random) -> Dict[str, Any]:
    template = choose_weighted_template(rng, LOCAL_TEMPLATES)
    src_ip = random_ip(rng, "192.168.0")
    if template.dest_port in {53, 80, 443} and rng.random() < 0.25:
        dest_ip = random_external_ip(rng)
    else:
        dest_ip = random_ip(rng, "192.168.0")

    return build_event(
        timestamp=timestamp,
        flow_id=100000 + index,
        src_ip=src_ip,
        dest_ip=dest_ip,
        template=template,
        rng=rng,
    )


def make_smb_event(index: int, timestamp: datetime, rng: random.Random) -> Dict[str, Any]:
    template = choose_weighted_template(rng, SMB_TEMPLATES)
    if template.dest_port in {80, 443} and rng.random() < 0.65:
        src_ip = random_external_ip(rng)
        dest_ip = random_ip(rng, "10.10.1")
    else:
        src_ip = random_ip(rng, rng.choice(["10.10.2", "10.10.3", "10.10.4"]))
        dest_ip = random_ip(rng, rng.choice(["10.10.1", "10.10.5"]))

    return build_event(
        timestamp=timestamp,
        flow_id=200000 + index,
        src_ip=src_ip,
        dest_ip=dest_ip,
        template=template,
        rng=rng,
    )


def make_enterprise_event(index: int, timestamp: datetime, rng: random.Random) -> Dict[str, Any]:
    template = choose_weighted_template(rng, ENTERPRISE_TEMPLATES)

    if template.interface == "dmz0":
        src_ip = random_external_ip(rng)
        dest_ip = random_ip(rng, "172.16.10")
    elif template.interface == "cloud0":
        src_ip = random_ip(rng, "10.80.14")
        dest_ip = random_external_ip(rng)
    elif template.dest_port == 53:
        src_ip = random_ip(rng, rng.choice(["10.50.21", "10.50.22", "10.50.23"]))
        dest_ip = random_ip(rng, "10.50.1")
    elif template.dest_port in {389, 445}:
        src_ip = random_ip(rng, rng.choice(["10.50.30", "10.50.31", "10.50.32"]))
        dest_ip = random_ip(rng, rng.choice(["10.50.2", "10.50.3"]))
    else:
        src_ip = random_ip(rng, "10.50.40")
        dest_ip = random_ip(rng, "10.50.10")

    return build_event(
        timestamp=timestamp,
        flow_id=300000 + index,
        src_ip=src_ip,
        dest_ip=dest_ip,
        template=template,
        rng=rng,
    )


def generate_events(
    profile: str,
    count: int,
    seed: int,
    start_time: datetime,
    shuffle: bool,
) -> List[Dict[str, Any]]:
    rng = random.Random(seed)
    events: List[Dict[str, Any]] = []
    current_time = start_time

    for index in range(1, count + 1):
        if profile == "local":
            current_time += timedelta(seconds=rng.randint(60, 600))
            event = make_local_event(index, current_time, rng)
        elif profile == "smb":
            current_time += timedelta(seconds=rng.randint(5, 90))
            event = make_smb_event(index, current_time, rng)
        elif profile == "enterprise":
            current_time += timedelta(seconds=rng.randint(1, 15))
            event = make_enterprise_event(index, current_time, rng)
        else:
            raise ValueError(f"Unknown profile: {profile}")

        events.append(event)

    events.sort(key=lambda item: item["timestamp"])

    if shuffle:
        rng.shuffle(events)

    return events


def write_jsonl(path: Path, events: List[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")


def summarize_events(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_signature: Dict[str, int] = {}
    by_category: Dict[str, int] = {}
    by_severity: Dict[str, int] = {}

    for event in events:
        alert = event["alert"]
        signature = alert["signature"]
        category = alert["category"]
        severity = str(alert["severity"])
        by_signature[signature] = by_signature.get(signature, 0) + 1
        by_category[category] = by_category.get(category, 0) + 1
        by_severity[severity] = by_severity.get(severity, 0) + 1

    return {
        "total": len(events),
        "by_signature": dict(sorted(by_signature.items(), key=lambda item: item[0])),
        "by_category": dict(sorted(by_category.items(), key=lambda item: item[0])),
        "by_severity": dict(sorted(by_severity.items(), key=lambda item: item[0])),
    }


def generate_default_set(output_dir: Path, seed: int, shuffle: bool) -> Dict[str, Any]:
    start_time = datetime(2026, 5, 28, 0, 0, 0, tzinfo=timezone.utc)
    jobs = [
        ("local", 100, output_dir / "local_sample.jsonl"),
        ("smb", 1000, output_dir / "smb_sample.jsonl"),
        ("enterprise", 10000, output_dir / "enterprise_sample.jsonl"),
    ]

    summaries: Dict[str, Any] = {}

    for profile, count, output_path in jobs:
        events = generate_events(
            profile=profile,
            count=count,
            seed=seed + len(profile),
            start_time=start_time,
            shuffle=shuffle,
        )
        write_jsonl(output_path, events)
        summaries[profile] = {
            "path": str(output_path),
            "summary": summarize_events(events),
        }
        print(f"[OK] {profile} sample written: {output_path} ({len(events)} events)")

    summary_path = output_dir / "sample_generation_summary.json"
    summary_path.write_text(json.dumps(summaries, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[OK] Summary written: {summary_path}")

    return summaries


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate local, SMB, and enterprise-scale Suricata/EVE-style security JSONL samples.",
    )
    parser.add_argument("--output-dir", type=Path, default=Path("sample_logs"))
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--shuffle", action="store_true")
    parser.add_argument("--profile", choices=["all", "local", "smb", "enterprise"], default="all")
    parser.add_argument("--count", type=int, default=None)
    parser.add_argument("--output", type=Path, default=None)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    start_time = datetime(2026, 5, 28, 0, 0, 0, tzinfo=timezone.utc)

    if args.profile == "all":
        if args.count is not None or args.output is not None:
            raise SystemExit("[ERROR] --count and --output are only used with a single --profile.")
        generate_default_set(args.output_dir, seed=args.seed, shuffle=args.shuffle)
        return

    default_counts = {
        "local": 100,
        "smb": 1000,
        "enterprise": 10000,
    }

    count = args.count if args.count is not None else default_counts[args.profile]
    output_path = args.output if args.output is not None else args.output_dir / f"{args.profile}_sample.jsonl"

    events = generate_events(
        profile=args.profile,
        count=count,
        seed=args.seed,
        start_time=start_time,
        shuffle=args.shuffle,
    )
    write_jsonl(output_path, events)

    summary = summarize_events(events)
    print(f"[OK] {args.profile} sample written: {output_path} ({len(events)} events)")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
