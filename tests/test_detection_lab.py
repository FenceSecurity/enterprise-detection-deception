from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from detection_lab.__main__ import ROOT, main, run_fixtures
from detection_lab.sigma_subset import Condition, RuleError, load_rule, load_rules, matches, validate_rule
from detection_lab.windows_events import normalize_xml


class DetectionRegressionTests(unittest.TestCase):
    def setUp(self):
        self.rules = load_rules(ROOT / "rules")
        self.share = next(rule for _, rule in self.rules if rule["id"] == "c07ace24-4b81-49bf-954d-e17c47c61327")

    def test_all_labeled_fixtures_have_exact_expected_match_sets(self):
        report = run_fixtures(ROOT / "rules", ROOT / "fixtures/cases.json")
        self.assertEqual(report["summary"]["failed"], 0)
        self.assertGreaterEqual(report["summary"]["cases"], 30)
        self.assertEqual(report["summary"]["rules"], 4)

    def test_deleting_share_boundary_causes_fixture_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp)
            for path, _ in self.rules:
                (dest / path.name).write_bytes(path.read_bytes())
            original = next(p for p, r in self.rules if r["id"] == self.share["id"])
            text = original.read_text().replace("        ShareName|endswith: '\\SecurityLab'\n", "")
            self.assertNotEqual(text, original.read_text())
            (dest / original.name).write_text(text)
            report = run_fixtures(dest, ROOT / "fixtures/cases.json")
            self.assertGreater(report["summary"]["failed"], 0)

    def test_windows_xml_combined_mask_produces_read_detection(self):
        event = normalize_xml((ROOT / "fixtures/windows/file_read.xml").read_text())
        matched = [r["id"] for _, r in self.rules if matches(r, event)]
        self.assertEqual(matched, ["119cf6b0-5069-48ac-a8d5-1dc32a9ada1c"])
        self.assertEqual(event["AccessMask"], "0x100081")

    def test_log_cleared_userdata_is_preserved(self):
        event = normalize_xml((ROOT / "fixtures/windows/log_cleared.xml").read_text())
        self.assertEqual(event["SubjectUserName"], "lab-admin")
        self.assertEqual([r["id"] for _, r in self.rules if matches(r, event)],
                         ["1b274a7e-bb9f-43c5-b27c-3048cd645aa8"])

    def test_missing_logsource_does_not_match(self):
        self.assertFalse(matches(self.share, {"EventID": 5145, "ShareName": "\\SecurityLab",
                                             "RelativeTargetName": "decoy-credentials.txt"}))

    def test_unsupported_regex_is_rejected_even_in_unreachable_selector(self):
        rule = copy.deepcopy(self.share)
        rule["detection"]["never_used"] = {"ObjectName|re": ".*"}
        with self.assertRaises(RuleError):
            validate_rule(rule)

    def test_duplicate_yaml_condition_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "duplicate.yml"
            path.write_text("title: First\ntitle: Replaced\n")
            with self.assertRaises(RuleError):
                load_rule(path)

    def test_yaml_alias_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "alias.yml"
            path.write_text("a: &alias [1, 2]\nb: *alias\n")
            with self.assertRaises(RuleError):
                load_rule(path)

    def test_unknown_selector_and_unsupported_condition_rejected(self):
        for condition in ("selection or missing", "1 of selection*", "selection | count() > 1",
                          "selection and", "__import__('os')", "(selection"):
            with self.subTest(condition=condition), self.assertRaises(RuleError):
                Condition(condition, {"selection"})

    def test_condition_precedence_and_negation(self):
        expr = Condition("a or b and not c", {"a", "b", "c"})
        self.assertTrue(expr.evaluate({"a": True, "b": False, "c": True}))
        self.assertFalse(expr.evaluate({"a": False, "b": True, "c": True}))
        grouped = Condition("(a or b) and not c", {"a", "b", "c"})
        self.assertFalse(grouped.evaluate({"a": True, "b": False, "c": True}))

    def test_type_confusion_does_not_match_event_id(self):
        rule = copy.deepcopy(self.share)
        rule["detection"]["selection"] = {"EventID": 1}
        source = {"product": "windows", "service": "security"}
        self.assertFalse(matches(rule, {"_source": source, "EventID": True}))
        self.assertFalse(matches(rule, {"_source": source, "EventID": "1"}))
        self.assertTrue(matches(rule, {"_source": source, "EventID": 1}))

    def test_list_or_and_all_are_distinct(self):
        rule = copy.deepcopy(self.share)
        rule["detection"]["selection"] = {"Command|contains|all": ["decoy", "read"]}
        event = {"_source": {"product": "windows", "service": "security"}, "Command": "DECOY only"}
        self.assertFalse(matches(rule, event))
        event["Command"] = "READ the DECOY"
        self.assertTrue(matches(rule, event))

    def test_wildcards_fail_instead_of_becoming_literal_matches(self):
        rule = copy.deepcopy(self.share)
        rule["detection"]["selection"]["RelativeTargetName"] = "*credentials*"
        with self.assertRaises(RuleError):
            validate_rule(rule)

    def test_unknown_expected_rule_id_fails(self):
        fixtures = json.loads((ROOT / "fixtures/cases.json").read_text())
        fixtures["cases"][0]["expected_rule_ids"] = ["not-a-real-rule"]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "cases.json"
            path.write_text(json.dumps(fixtures))
            with self.assertRaises(ValueError):
                run_fixtures(ROOT / "rules", path)

    def test_evidence_contains_hashes_and_scope(self):
        report = run_fixtures(ROOT / "rules", ROOT / "fixtures/cases.json")
        self.assertEqual(report["data_classification"], "synthetic")
        self.assertIn("no Windows host or SIEM tested", report["validation_scope"])
        self.assertEqual(len(report["fixtures_sha256"]), 64)
        self.assertTrue(all(len(rule["sha256"]) == 64 for rule in report["rules"]))

    def test_xml_rejects_entities_and_reserved_field_overwrite(self):
        with self.assertRaises(ValueError):
            normalize_xml('<!DOCTYPE x [<!ENTITY a "b">]><x/>')
        text = (ROOT / "fixtures/windows/file_read.xml").read_text()
        text = text.replace('<Data Name="ObjectType">File</Data>', '<Data Name="EventID">1102</Data>')
        with self.assertRaises(ValueError):
            normalize_xml(text)

    def test_normalizer_rejects_unknown_channel(self):
        text = (ROOT / "fixtures/windows/file_read.xml").read_text().replace("<Channel>Security</Channel>", "<Channel>Unknown</Channel>")
        with self.assertRaises(ValueError):
            normalize_xml(text)

    def test_cli_writes_reproducible_scope_labeled_outputs(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(main(["test", "--output", temp]), 0)
            report = json.loads((Path(temp) / "detection-report.json").read_text())
            self.assertEqual(report["summary"]["failed"], 0)
            self.assertIn("synthetic", (Path(temp) / "detection-report.md").read_text())


if __name__ == "__main__":
    unittest.main()
