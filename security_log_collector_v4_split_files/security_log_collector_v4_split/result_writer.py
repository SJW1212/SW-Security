from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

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
