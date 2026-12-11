"""Run the pytest suite and write the test-case table to results/test_report.md.

    python tests/run_test_report.py
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import config  # noqa: E402
from tests import test_app  # noqa: E402


def main():
    exit_code = pytest.main([str(ROOT / "tests" / "test_app.py"), "-q", "-p", "no:cacheprovider"])
    rows = sorted(test_app.RECORDS, key=lambda r: r["id"])
    lines = ["| ID | Test | Input | Expected output | Actual output | Status |",
             "|---|---|---|---|---|---|"]
    esc = lambda s: str(s).replace("|", "/").replace("\n", " ")
    for r in rows:
        lines.append(f"| {r['id']} | {esc(r['test'])} | {esc(r['input'])} | "
                     f"{esc(r['expected'])} | {esc(r['actual'])} | {r['status']} |")
    passed = sum(r["status"] == "PASS" for r in rows)
    lines.append(f"\n**{passed} of {len(rows)} recorded checks passed.**")
    config.RESULTS_DIR.mkdir(exist_ok=True)
    (config.RESULTS_DIR / "test_report.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
