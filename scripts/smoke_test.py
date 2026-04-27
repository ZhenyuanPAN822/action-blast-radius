from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    result = subprocess.run(
        [sys.executable, str(ROOT / "radar.py"), str(ROOT / "sample-repo"), "--json"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=True,
    )
    report = json.loads(result.stdout)
    assert report["workflow_count"] == 2, report
    assert report["finding_count"] >= 5, report
    assert report["risk_score"] >= 70, report
    assert report["classification"] == "HIGH_BLAST_RADIUS", report
    print("Smoke test passed")
    print(f"Workflows: {report['workflow_count']}")
    print(f"Findings: {report['finding_count']}")
    print(f"Risk score: {report['risk_score']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
