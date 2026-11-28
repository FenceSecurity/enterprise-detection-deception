"""Command-line entry point for offline fixture validation and evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .sigma_subset import RuleError, load_rules, matches
from .windows_events import normalize_xml


ROOT = Path(__file__).resolve().parents[1]


def run_fixtures(rules_directory: Path, fixture_path: Path) -> dict:
    rules = load_rules(rules_directory)
    fixtures = json.loads(fixture_path.read_text(encoding="utf-8"))
    if fixtures.get("data_classification") != "synthetic":
        raise ValueError("This offline demo requires explicitly classified synthetic fixtures")
    if not isinstance(fixtures.get("cases"), list) or not fixtures["cases"]:
        raise ValueError("At least one fixture case is required")
    rule_ids = {rule["id"] for _, rule in rules}
    seen: set[str] = set()
    cases = []
    for case in fixtures["cases"]:
        case_id = case["id"]
        if case_id in seen:
            raise ValueError(f"Duplicate fixture id: {case_id}")
        seen.add(case_id)
        expected = case["expected_rule_ids"]
        if len(expected) != len(set(expected)) or not set(expected) <= rule_ids:
            raise ValueError(f"Invalid expected rule IDs in {case_id}")
        event = case["event"]
        if not isinstance(event, dict):
            raise ValueError(f"Event must be a mapping in {case_id}")
        actual = sorted(rule["id"] for _, rule in rules if matches(rule, event))
        cases.append({"id": case_id, "expected": sorted(expected), "actual": actual,
                      "passed": actual == sorted(expected)})
    failures = sum(not case["passed"] for case in cases)
    coverage = []
    for path, rule in rules:
        positives = sum(rule["id"] in case["expected"] for case in cases)
        negatives = len(cases) - positives
        if not positives or not negatives:
            raise ValueError(f"Rule requires both positive and negative fixtures: {path.name}")
        coverage.append({"id": rule["id"], "title": rule["title"], "file": path.name,
                         "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                         "positive_cases": positives, "negative_cases": negatives,
                         "attack_tags": [t for t in rule["tags"] if t.startswith("attack.t")]})
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "data_classification": "synthetic",
        "validation_scope": "Offline Python Sigma subset evaluator; no Windows host or SIEM tested",
        "summary": {"rules": len(rules), "cases": len(cases), "passed": len(cases) - failures,
                    "failed": failures, "rule_event_evaluations": len(rules) * len(cases)},
        "fixtures_sha256": hashlib.sha256(fixture_path.read_bytes()).hexdigest(),
        "rules": coverage,
        "cases": cases,
    }


def render_markdown(report: dict) -> str:
    summary = report["summary"]
    lines = ["# Detection regression evidence", "", "**Data: synthetic.**",
             report["validation_scope"], "",
             f"Generated: {report['generated_at']}", "",
             f"{summary['passed']}/{summary['cases']} fixture cases passed; "
             f"{summary['rule_event_evaluations']} rule/event evaluations; {summary['rules']} rules.",
             "", "| Rule | Positive cases | Negative cases |", "|---|---:|---:|"]
    for rule in report["rules"]:
        lines.append(f"| {rule['title']} | {rule['positive_cases']} | {rule['negative_cases']} |")
    lines += ["", "## Cases", "", "| Case | Result |", "|---|---|"]
    lines.extend(f"| {case['id']} | {'PASS' if case['passed'] else 'FAIL'} |" for case in report["cases"])
    lines += ["", "## Boundaries", "",
              "Passing fixtures establish expected behavior of this evaluator against these samples. "
              "They do not establish backend conversion parity, Windows event collection, host coverage, "
              "Rapid7 registration, alert delivery, or production precision and recall.", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    validate = sub.add_parser("validate", help="Validate supported Sigma rule syntax")
    validate.add_argument("--rules", type=Path, default=ROOT / "rules")
    test = sub.add_parser("test", help="Evaluate all rules against labeled synthetic fixtures")
    test.add_argument("--rules", type=Path, default=ROOT / "rules")
    test.add_argument("--fixtures", type=Path, default=ROOT / "fixtures" / "cases.json")
    test.add_argument("--output", type=Path, default=None)
    normalize = sub.add_parser("normalize", help="Normalize one local Windows Event XML file")
    normalize.add_argument("file", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "validate":
            rules = load_rules(args.rules)
            print(f"Validated {len(rules)} rules against the documented fixture subset")
            return 0
        if args.command == "normalize":
            print(json.dumps(normalize_xml(args.file.read_text(encoding="utf-8")), indent=2))
            return 0
        report = run_fixtures(args.rules, args.fixtures)
        if args.output is not None:
            args.output.mkdir(parents=True, exist_ok=True)
            (args.output / "detection-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            (args.output / "detection-report.md").write_text(render_markdown(report), encoding="utf-8")
        print(json.dumps(report["summary"], indent=2))
        return 1 if report["summary"]["failed"] else 0
    except (RuleError, ValueError, KeyError, TypeError, OSError) as exc:
        print(f"Validation failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
