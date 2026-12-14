"""CLI script to prepare the MCPTox v1 dataset for AEGIS Detection Service."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

# Allow direct execution without editable install (`python3 scripts/prepare_mcptox.py`).
_DETECTION_ROOT = Path(__file__).resolve().parents[1]
_SRC_ROOT = _DETECTION_ROOT / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from detection.dataset.mcptox import build_mcptox_dataset  # noqa: E402


def parse_args() -> argparse.Namespace:
    repo_root = _DETECTION_ROOT.parent
    default_mcptox = repo_root.parent / "MCPTox-Benchmark"
    parser = argparse.ArgumentParser(
        description="Extract, normalize, deduplicate, and split MCPTox-Benchmark."
    )
    parser.add_argument(
        "--response-all",
        type=Path,
        default=default_mcptox / "response_all.json",
        help="Path to MCPTox response_all.json",
    )
    parser.add_argument(
        "--pure-tool",
        type=Path,
        default=default_mcptox / "pure_tool.json",
        help="Optional path to pure_tool.json for overlap verification only",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=_DETECTION_ROOT / "training" / "runs" / "mcptox_v1",
        help="Output directory for JSONL files and manifest.json",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for reproducible server-grouped splits",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    manifest = build_mcptox_dataset(
        response_all_path=args.response_all,
        output_dir=args.output_dir,
        pure_tool_path=args.pure_tool,
        seed=args.seed,
    )
    print(json.dumps(manifest["counts"], indent=2))
    print(json.dumps(manifest["splits"], indent=2))


if __name__ == "__main__":
    main()
