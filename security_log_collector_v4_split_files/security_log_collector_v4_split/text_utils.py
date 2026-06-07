from __future__ import annotations

import ctypes
import json
import platform
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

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
