from __future__ import annotations

from .cli import CLI
from .factory import build_analyzer

def main() -> int:
    config = CLI.parse_args()
    analyzer = build_analyzer(config)
    return analyzer.run()

if __name__ == "__main__":
    raise SystemExit(main())
