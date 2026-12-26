"""Entrypoint for `python -m pqc_scan`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pqc_scan.gate import run_policy_gate


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PQC CBOM policy gate CLI")
    parser.add_argument("--policy", required=True, type=Path, help="Path to policy.yaml")
    parser.add_argument("--target", required=True, type=Path, help="Python file or directory to scan")
    parser.add_argument("--baseline", type=Path, default=None, help="Optional baseline CBOM 1.7 JSON")
    parser.add_argument("--sarif", type=Path, default=None, help="Optional output SARIF 2.1.0 JSON path")
    parser.add_argument("--cbom-out", type=Path, default=None, help="Optional output CBOM 1.7 JSON path")
    args = parser.parse_args(argv)

    code, report = run_policy_gate(
        policy_path=args.policy,
        target_path=args.target,
        baseline_path=args.baseline,
        sarif_out=args.sarif,
        cbom_out=args.cbom_out,
    )
    print(json.dumps(report, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
