"""Writes examples/plan-crm-prod.json and examples/plan-crm-prod.md from the synthetic data of the unit tests.

Run: python tests/make_example.py
No PCE is needed. The unit test test_example_matches_the_tool checks that the files match this output.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)

from illumio_rf import cli  # noqa: E402
from illumio_rf import ringfence as rf  # noqa: E402
import test_illumio_rf as fixture  # noqa: E402

EXAMPLE = os.path.join(HERE, "..", "examples", "plan-crm-prod.json")
FIXED_TIME = "2026-01-01T00:00:00Z"


def build():
    """The plan that `plan --app CRM --env Prod --outbound observed -o plan-crm-prod.json` makes on the fake PCE."""
    real = rf._now_iso
    rf._now_iso = lambda: FIXED_TIME
    try:
        c = fixture.FakePCE()
        plan = rf.build_plan(c, "CRM", "Prod", direction="both", pce_url=c.base)
    finally:
        rf._now_iso = real
    plan["generated_at"] = FIXED_TIME
    return plan


def outputs(plan, path=EXAMPLE):
    import json
    report = cli.report_path(path)
    return (json.dumps(cli.plan_for_apply(plan, report), ensure_ascii=False, indent=2) + "\n",
            cli.render_report(plan))


if __name__ == "__main__":
    data, report = outputs(build())
    os.makedirs(os.path.dirname(EXAMPLE), exist_ok=True)
    with open(EXAMPLE, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(data)
    with open(cli.report_path(EXAMPLE), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(report)
    print("Wrote " + os.path.normpath(EXAMPLE) + " and its .md")
