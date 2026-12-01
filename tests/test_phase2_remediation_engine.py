"""Synthetic tests for conservative Phase 2 remediation proposals."""

from dataclasses import replace
import ast
import copy
import json
import unittest

from phase2.detectors.ast_context import ASTContextDetector
from phase2.models import Decision, Evidence, EvidenceGrade, Finding, SourceUnit, ValidationResult, ValidationStatus
from phase2.orchestrator import AnalysisOptions, AnalysisOrchestrator
from phase2.policy import DecisionEngine
from phase2.remediation import RemediationEngine
from phase2.reconciliation.finding_correlator import FindingCorrelator


def _strong():
    return ValidationResult(ValidationStatus.SUPPORTED, EvidenceGrade.STRONG,
                            recommended_decision=Decision.REPORT)


def _policy(finding, outcome="HUMAN_REVIEW"):
    result = DecisionEngine().evaluate((finding,), validation_results={finding.finding_id: _strong()})
    if outcome != "HUMAN_REVIEW":
        record = result["decisions"][finding.finding_id]
        record["outcome"] = outcome
        record["recommended_decision"] = {
            "CONFLICT_REVIEW": "ABSTAIN", "UNSUPPORTED_EVIDENCE": "REJECT", "ABSTAIN": "ABSTAIN"
        }.get(outcome, "ABSTAIN")
        if outcome == "CONFLICT_REVIEW":
            record["reason_codes"] = ["RELATED_ASSESSMENTS_DISAGREE"]
            record["disagreement_references"] = [{
                "disagreement_id": "dis_" + "a" * 24,
                "relationship_group_id": "corr_" + "b" * 24,
                "conflicting_fields": ["status"],
                "differences": {"status": {finding.finding_id: "SUPPORTED", "f_" + "c" * 24: "INCONCLUSIVE"}},
            }]
            record["correlation_references"] = [{"group_id": "corr_" + "b" * 24,
                                                  "relationship_type": "POTENTIALLY_RELATED"}]
    return result


def _baseline_eval(finding):
    return Finding(
        file=finding.file, commit_sha=finding.commit_sha, source_hash=finding.source_hash,
        start_line=finding.start_line, end_line=finding.end_line, category="Dynamic execution",
        title="Use of eval()",
        evidence=Evidence(finding.start_line, finding.end_line, finding.evidence.excerpt,
                          "baseline_pattern_rules", {}),
        detector_id="baseline_pattern_rules:Use of eval()",
    )


def _bandit_eval(finding):
    return Finding(
        file=finding.file, commit_sha=finding.commit_sha, source_hash=finding.source_hash,
        start_line=finding.start_line, end_line=finding.end_line, category="blacklist",
        title="B307 eval call",
        evidence=Evidence(finding.start_line, finding.end_line, finding.evidence.excerpt, "bandit", {}),
        detector_id="bandit:B307", detector_metadata={"test_id": "B307"},
    )


def _exact_groups(findings):
    return FindingCorrelator().correlate(findings)["exact_duplicate_groups"]


class RemediationEngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = RemediationEngine()
        self.detector = ASTContextDetector()

    def _run(self, source, *, validation=True, outcome="HUMAN_REVIEW", reconciliation=None):
        unit = SourceUnit(source, "src/synthetic.py", "commit-test")
        findings = self.detector.detect(unit)
        validations = {item.finding_id: _strong() for item in findings} if validation else None
        decisions = {item.finding_id: _policy(item, outcome)["decisions"][item.finding_id] for item in findings}
        result = self.engine.propose(unit, findings, validation_results=validations,
                                     reconciliation=reconciliation,
                                     policy_result={"schema_version": "1.0", "policy_version": "2.6.1", "decisions": decisions})
        return unit, findings, result

    def test_literal_eval_gets_minimal_in_memory_patch(self):
        source = 'value = eval("42")  # retain comment\n'
        unit, findings, result = self._run(source)
        proposal = result["proposals"][0]
        self.assertEqual(proposal["status"], "PATCH_SYNTAX_VALIDATED")
        self.assertEqual(proposal["patch"]["line_range"], {"start": 1, "end": 1})
        self.assertIn('-value = eval("42")', proposal["patch"]["unified_diff"])
        self.assertIn('+value = 42', proposal["patch"]["unified_diff"])
        self.assertEqual(unit.source, source)
        self.assertEqual(findings[0].source_hash, unit.source_hash)

    def test_nonliteral_eval_and_context_sensitive_rules_never_get_patch(self):
        examples = (
            "eval(user_input)", "exec(code)",
            "from PIL import ImageMath\nImageMath.eval(expr)",
            "import subprocess\nsubprocess.run(command, shell=True)",
            "import os\nos.system(command)",
            "import pickle\npickle.loads(blob)",
            "print(password)",
        )
        for source in examples:
            with self.subTest(source=source):
                _, findings, result = self._run(source)
                for proposal in result["proposals"]:
                    self.assertIsNone(proposal["patch"])
                    self.assertIn(proposal["status"], {"MANUAL_REVIEW_REQUIRED", "NO_SAFE_AUTOMATIC_FIX"})
                self.assertTrue(findings)

    def test_all_six_ast_rule_families_have_specific_guidance(self):
        examples = {
            "builtin_eval": 'eval("42")', "builtin_exec": "exec(code)",
            "pillow_imagemath_eval": "from PIL import ImageMath\nImageMath.eval(expr)",
            "subprocess_shell_true": "import subprocess\nsubprocess.run(cmd, shell=True)",
            "os_system": "import os\nos.system(cmd)",
            "pickle_deserialization": "import pickle\npickle.load(stream)",
            "sensitive_value_output": "print(password)",
        }
        for rule, source in examples.items():
            with self.subTest(rule=rule):
                _, findings, result = self._run(source)
                self.assertTrue(findings)
                self.assertEqual(findings[0].evidence.detector_id, "ast_context")
                self.assertTrue(any(item["rule_id"] == rule for item in result["proposals"]))
                self.assertTrue(all(item["safer_approach"] for item in result["proposals"]))
                self.assertTrue(all(item["detector_id"].startswith("ast_context:")
                                    for item in result["proposals"]))

    def test_os_system_provenance_maps_to_its_guidance_and_conflict_blocks_patch(self):
        _, findings, result = self._run('import os\nos.system("echo " + value)')
        proposal = result["proposals"][0]
        self.assertEqual(findings[0].detector_id, "ast_context:os_system")
        self.assertEqual(proposal["rule_id"], "os_system")
        self.assertIn("subprocess", proposal["safer_approach"])

        _, _, conflicted = self._run(
            'import os\nos.system("echo " + value)', outcome="CONFLICT_REVIEW",
        )
        conflict_proposal = conflicted["proposals"][0]
        self.assertEqual(conflict_proposal["rule_id"], "os_system")
        self.assertEqual(conflict_proposal["status"], "MANUAL_REVIEW_REQUIRED")
        self.assertIsNone(conflict_proposal["patch"])

    def test_missing_and_nonhuman_review_eligibility_do_not_generate_patch(self):
        for validation, outcome in ((False, "HUMAN_REVIEW"), (True, "ABSTAIN"),
                                    (True, "CONFLICT_REVIEW"), (True, "UNSUPPORTED_EVIDENCE")):
            with self.subTest(validation=validation, outcome=outcome):
                _, _, result = self._run('eval("42")', validation=validation, outcome=outcome)
                self.assertIsNone(result["proposals"][0]["patch"])

    def test_unknown_rule_is_manual_review_with_no_patch(self):
        unit = SourceUnit("eval('42')", "src/unknown.py", "commit-test")
        finding = replace(self.detector.detect(unit)[0], detector_id="future:unknown")
        result = self.engine.propose(unit, (finding,), validation_results={finding.finding_id: _strong()},
                                     policy_result=_policy(finding))
        self.assertEqual(result["proposals"][0]["status"], "MANUAL_REVIEW_REQUIRED")
        self.assertIsNone(result["proposals"][0]["patch"])

    def test_inconsistent_ast_evidence_detector_provenance_uses_unknown_fallback(self):
        unit = SourceUnit("import os\nos.system(command)", "src/provenance.py", "commit-provenance")
        original = self.detector.detect(unit)[0]
        altered_evidence = Evidence(
            original.evidence.start_line, original.evidence.end_line, original.evidence.excerpt,
            "baseline_pattern_rules", original.evidence.ast_evidence,
            original.evidence.validation_reasons,
        )
        finding = replace(original, evidence=altered_evidence)
        policy = _policy(finding)
        result = self.engine.propose(
            unit, (finding,), validation_results={finding.finding_id: _strong()}, policy_result=policy,
        )
        self.assertEqual(result["proposals"][0]["rule_id"], "unknown")
        self.assertIn("UNRECOGNIZED_REMEDIATION_RULE", result["proposals"][0]["reason_codes"])

    def test_finding_from_different_source_identity_cannot_receive_patch(self):
        original = SourceUnit('eval("42")', "src/identity.py", "commit-old")
        finding = self.detector.detect(original)[0]
        changed = SourceUnit('eval("43")', original.file, "commit-new")
        result = self.engine.propose(
            changed, (finding,), validation_results={finding.finding_id: _strong()},
            policy_result=_policy(finding),
        )
        proposal = result["proposals"][0]
        self.assertIsNone(proposal["patch"])
        self.assertEqual(proposal["status"], "NO_SAFE_AUTOMATIC_FIX")
        self.assertIn("does not match", proposal["explanation"])

    def test_exact_duplicates_reuse_one_patch_record_and_keep_all_finding_ids(self):
        unit = SourceUnit('eval("42")', "src/duplicate.py", "commit-test")
        ast_finding = self.detector.detect(unit)[0]
        baseline = _baseline_eval(ast_finding)
        findings = (ast_finding, baseline)
        validations = {item.finding_id: _strong() for item in findings}
        policies = {item.finding_id: _policy(item)["decisions"][item.finding_id] for item in findings}
        result = self.engine.propose(
            unit, findings, validation_results=validations,
            reconciliation={"exact_duplicate_groups": _exact_groups(findings), "assessment_disagreements": []},
            policy_result={"schema_version": "1.0", "policy_version": "2.6.1", "decisions": policies},
        )
        self.assertEqual(len(result["proposals"]), 1)
        self.assertEqual(set(result["proposals"][0]["finding_ids"]), {item.finding_id for item in findings})

    def test_incomplete_exact_duplicate_groups_block_all_visible_members(self):
        unit = SourceUnit('first = eval("1")\nsecond = eval("2")\nthird = eval("3")\n',
                          "src/incomplete-duplicate.py", "commit-incomplete-duplicate")
        first, second, third = self.detector.detect(unit)
        second_copy = _baseline_eval(second)
        findings = (first, second, second_copy, third)
        validations = {item.finding_id: _strong() for item in findings}
        policies = {item.finding_id: _policy(item)["decisions"][item.finding_id]
                    for item in {item.finding_id: item for item in findings}.values()}
        first_visible = second.finding_id
        copy_id = second_copy.finding_id
        malformed_groups = (
            [first_visible, copy_id, "f_ghost"],
            [first_visible, copy_id, ""],
            [first_visible, copy_id, first_visible],
        )
        for members in malformed_groups:
            with self.subTest(members=members):
                valid = _exact_groups((second, second_copy))[0]
                reconciliation = {"exact_duplicate_groups": [{**valid, "finding_ids": members}],
                                  "assessment_disagreements": []}
                snapshot = copy.deepcopy((findings, reconciliation))
                result = self.engine.propose(
                    unit, findings, validation_results=validations,
                    policy_result={"schema_version": "1.0", "policy_version": "2.6.1", "decisions": policies},
                    reconciliation=reconciliation,
                )
                by_id = {record["finding_id"]: record for record in result["proposals"]}
                group_record = next(record for record in result["proposals"]
                                    if set(record["finding_ids"]) >= {second.finding_id, second_copy.finding_id})
                self.assertIsNone(group_record["patch"])
                self.assertIn("INCOMPLETE_DUPLICATE_GROUP_METADATA", group_record["reason_codes"])
                self.assertEqual(group_record["declared_finding_ids"], sorted(item for item in members if isinstance(item, str)))
                self.assertIsNotNone(by_id[first.finding_id]["patch"])
                self.assertIsNotNone(by_id[third.finding_id]["patch"])
                self.assertEqual(copy.deepcopy((findings, reconciliation)), snapshot)

    def test_orphan_duplicate_group_is_reported_without_blocking_unrelated_finding(self):
        unit = SourceUnit('value = eval("42")\n', "src/orphan-group.py", "commit-orphan-group")
        finding = self.detector.detect(unit)[0]
        orphan = {
            "group_id": "corr_" + "1" * 24,
            "finding_ids": ["f_" + "a" * 24, "f_" + "b" * 24],
            "relationship_type": "EXACT_DUPLICATE",
        }
        reconciliation = {"exact_duplicate_groups": [orphan], "assessment_disagreements": []}
        snapshot = copy.deepcopy((finding, reconciliation))
        result = self.engine.propose(
            unit, (finding,), validation_results={finding.finding_id: _strong()},
            policy_result=_policy(finding), reconciliation=reconciliation,
        )
        self.assertEqual(result["proposals"][0]["status"], "PATCH_SYNTAX_VALIDATED")
        self.assertEqual(result["unscoped_duplicate_group_diagnostics"][0]["unresolved_finding_ids"],
                         sorted(orphan["finding_ids"]))
        json.dumps(result, sort_keys=True, allow_nan=False)
        self.assertEqual((finding, reconciliation), snapshot)

    def test_partially_visible_group_blocks_visible_member_and_preserves_diagnostic(self):
        unit = SourceUnit('first = eval("1")\nsecond = eval("2")\n',
                          "src/partial-orphan.py", "commit-partial-orphan")
        first, second = self.detector.detect(unit)
        partial = {
            "group_id": "corr_" + "2" * 24,
            "finding_ids": [first.finding_id, "f_" + "c" * 24],
            "relationship_type": "EXACT_DUPLICATE",
        }
        findings = (first, second)
        result = self.engine.propose(
            unit, findings, validation_results={item.finding_id: _strong() for item in findings},
            policy_result={"schema_version": "1.0", "policy_version": "2.6.1",
                           "decisions": {item.finding_id: _policy(item)["decisions"][item.finding_id]
                                         for item in findings}},
            reconciliation={"exact_duplicate_groups": [partial], "assessment_disagreements": []},
        )
        by_id = {item["finding_id"]: item for item in result["proposals"]}
        self.assertIsNone(by_id[first.finding_id]["patch"])
        self.assertIn("INCOMPLETE_DUPLICATE_GROUP_METADATA", by_id[first.finding_id]["reason_codes"])
        self.assertIsNotNone(by_id[second.finding_id]["patch"])
        self.assertEqual(by_id[first.finding_id]["declared_finding_ids"], sorted(partial["finding_ids"]))
        self.assertEqual(by_id[first.finding_id]["unresolved_finding_ids"], [partial["finding_ids"][1]])

    def test_multiple_orphan_groups_and_input_order_preserve_unrelated_eligibility(self):
        unit = SourceUnit('one = eval("1")\ntwo = eval("2")\n',
                          "src/multiple-orphans.py", "commit-multiple-orphans")
        findings = self.detector.detect(unit)
        groups = [
            {"group_id": "corr_" + "3" * 24, "finding_ids": ["f_" + "d" * 24],
             "relationship_type": "EXACT_DUPLICATE"},
            {"group_id": "corr_" + "4" * 24, "finding_ids": ["f_" + "e" * 24, "f_" + "f" * 24],
             "relationship_type": "EXACT_DUPLICATE"},
        ]
        validations = {item.finding_id: _strong() for item in findings}
        policy = {"schema_version": "1.0", "policy_version": "2.6.1",
                  "decisions": {item.finding_id: _policy(item)["decisions"][item.finding_id]
                                for item in findings}}
        source_snapshot = copy.deepcopy((findings, groups))

        def run(ordered):
            return self.engine.propose(
                unit, findings, validation_results=validations, policy_result=policy,
                reconciliation={"exact_duplicate_groups": ordered, "assessment_disagreements": []},
            )

        forward, reverse = run(groups), run(list(reversed(groups)))
        self.assertEqual(forward, reverse)
        self.assertEqual(len(forward["unscoped_duplicate_group_diagnostics"]), 2)
        self.assertTrue(all(item["patch"] is not None for item in forward["proposals"]))
        self.assertEqual((findings, groups), source_snapshot)

    def test_valid_partial_and_orphan_groups_have_scoped_diagnostics(self):
        unit = SourceUnit('first = eval("1")\nsecond = eval("2")\n',
                          "src/mixed-group-scope.py", "commit-mixed-group-scope")
        first, second = self.detector.detect(unit)
        first_copy = _baseline_eval(first)
        findings = (first, first_copy, second)
        valid = _exact_groups((first, first_copy))[0]
        partial = {**valid, "group_id": "corr_" + "5" * 24,
                   "finding_ids": [first.finding_id, first_copy.finding_id, "f_" + "9" * 24]}
        orphan = {"group_id": "corr_" + "6" * 24,
                  "finding_ids": ["f_" + "7" * 24, "f_" + "8" * 24],
                  "relationship_type": "EXACT_DUPLICATE"}
        validation = {item.finding_id: _strong() for item in findings}
        policy = {"schema_version": "1.0", "policy_version": "2.6.1",
                  "decisions": {item.finding_id: _policy(item)["decisions"][item.finding_id]
                                for item in findings}}
        reconciliation = {"exact_duplicate_groups": [valid, partial, orphan],
                          "assessment_disagreements": []}
        snapshot = copy.deepcopy((findings, reconciliation))
        result = self.engine.propose(unit, findings, validation_results=validation,
                                     policy_result=policy, reconciliation=reconciliation)
        group = next(item for item in result["proposals"] if len(item["finding_ids"]) > 1)
        unrelated = next(item for item in result["proposals"] if item["finding_ids"] == [second.finding_id])
        self.assertIsNone(group["patch"])
        self.assertIn("INCOMPLETE_DUPLICATE_GROUP_METADATA", group["reason_codes"])
        self.assertEqual(group["unresolved_finding_ids"], ["f_" + "9" * 24])
        self.assertEqual(unrelated["status"], "PATCH_SYNTAX_VALIDATED")
        self.assertEqual(len(result["unscoped_duplicate_group_diagnostics"]), 1)
        self.assertEqual(result["unscoped_duplicate_group_diagnostics"][0]["group_id"], orphan["group_id"])
        self.assertEqual((findings, reconciliation), snapshot)

    def test_malformed_declared_values_are_preserved_as_json_diagnostics(self):
        unit = SourceUnit('eval("42")', "src/malformed-members.py", "commit-malformed-members")
        finding = self.detector.detect(unit)[0]
        malformed_values = (None, 7, "", ["nested", "id"], {"member": "bad"})
        for invalid_value in malformed_values:
            with self.subTest(invalid_value=invalid_value):
                group = {
                    "group_id": "corr_" + "8" * 24,
                    "relationship_type": "EXACT_DUPLICATE",
                    "finding_ids": [finding.finding_id, invalid_value],
                    "source_identity": {"file": unit.file, "commit_sha": unit.commit_sha,
                                        "source_hash": unit.source_hash},
                    "operation_fingerprints": ["python:eval"],
                }
                reconciliation = {"exact_duplicate_groups": [group], "assessment_disagreements": []}
                before = copy.deepcopy(reconciliation)
                result = self.engine.propose(
                    unit, (finding,), validation_results={finding.finding_id: _strong()},
                    policy_result=_policy(finding), reconciliation=reconciliation,
                )
                proposal = result["proposals"][0]
                self.assertIsNone(proposal["patch"])
                self.assertIn("INCOMPLETE_DUPLICATE_GROUP_METADATA", proposal["reason_codes"])
                self.assertEqual(proposal["declared_member_values"], [finding.finding_id, invalid_value])
                self.assertIn(finding.finding_id, proposal["declared_finding_ids"])
                self.assertIn(invalid_value, proposal["unresolved_member_values"])
                if isinstance(invalid_value, str):
                    self.assertIn(invalid_value, proposal["unresolved_finding_ids"])
                repeated = self.engine.propose(
                    unit, (finding,), validation_results={finding.finding_id: _strong()},
                    policy_result=_policy(finding), reconciliation=reconciliation,
                )
                self.assertEqual(json.dumps(result, sort_keys=True), json.dumps(repeated, sort_keys=True))
                self.assertEqual(reconciliation, before)

    def test_mixed_malformed_group_keeps_all_visible_members_blocked(self):
        unit = SourceUnit('eval("42")', "src/mixed-members.py", "commit-mixed-members")
        finding = self.detector.detect(unit)[0]
        peer = _baseline_eval(finding)
        group = {**_exact_groups((finding, peer))[0],
                 "finding_ids": [finding.finding_id, peer.finding_id, None, 9]}
        result = self.engine.propose(
            unit, (finding, peer),
            validation_results={finding.finding_id: _strong(), peer.finding_id: _strong()},
            policy_result={"schema_version": "1.0", "policy_version": "2.6.1",
                           "decisions": {item.finding_id: _policy(item)["decisions"][item.finding_id]
                                         for item in (finding, peer)}},
            reconciliation={"exact_duplicate_groups": [group], "assessment_disagreements": []},
        )
        proposal = result["proposals"][0]
        self.assertIsNone(proposal["patch"])
        self.assertEqual(proposal["finding_ids"], sorted((finding.finding_id, peer.finding_id)))
        self.assertEqual(proposal["declared_member_values"],
                         [finding.finding_id, peer.finding_id, None, 9])
        self.assertIn(None, proposal["declared_member_values"])
        self.assertIn(9, proposal["declared_member_values"])

    def test_complete_duplicate_group_requires_all_ids_and_is_supported(self):
        unit = SourceUnit('eval("42")', "src/valid-duplicate.py", "commit-valid-duplicate")
        finding = self.detector.detect(unit)[0]
        other = _baseline_eval(finding)
        findings = (finding, other)
        policies = {item.finding_id: _policy(item)["decisions"][item.finding_id] for item in findings}
        result = self.engine.propose(
            unit, findings, validation_results={item.finding_id: _strong() for item in findings},
            reconciliation={"exact_duplicate_groups": _exact_groups(findings), "assessment_disagreements": []},
            policy_result={"schema_version": "1.0", "policy_version": "2.6.1", "decisions": policies},
        )
        self.assertEqual(len(result["proposals"]), 1)
        self.assertEqual(result["proposals"][0]["status"], "PATCH_SYNTAX_VALIDATED")

    def test_overlapping_exact_groups_form_one_deterministic_component(self):
        unit = SourceUnit('eval("42")', "src/overlap-groups.py", "commit-overlap")
        ast_finding = self.detector.detect(unit)[0]
        baseline = _baseline_eval(ast_finding)
        bandit = _bandit_eval(ast_finding)
        findings = (ast_finding, baseline, bandit)
        all_groups = _exact_groups(findings)
        self.assertEqual(len(all_groups), 3)
        validation = {item.finding_id: _strong() for item in findings}
        policy = DecisionEngine().evaluate(findings, validation_results=validation)
        outputs = []
        from itertools import permutations
        for group_order in permutations(all_groups):
            reconciliation = {"exact_duplicate_groups": list(group_order), "assessment_disagreements": []}
            outputs.append(self.engine.propose(
                unit, findings, validation_results=validation, policy_result=policy,
                reconciliation=reconciliation,
            ))
        self.assertTrue(all(output == outputs[0] for output in outputs))
        proposals = outputs[0]["proposals"]
        self.assertEqual(len(proposals), 1)
        proposal = proposals[0]
        self.assertEqual(proposal["finding_ids"], sorted(item.finding_id for item in findings))
        self.assertEqual(proposal["correlation_references"], sorted(item["group_id"] for item in all_groups))
        self.assertRegex(proposal["canonical_group_id"], r"^dup_[0-9a-f]{24}$")
        self.assertEqual(proposal["status"], "PATCH_SYNTAX_VALIDATED")

    def test_disconnected_duplicate_components_remain_separate(self):
        unit = SourceUnit('eval("1")\neval("2")', "src/disconnected-groups.py", "commit-disconnected")
        ast_findings = self.detector.detect(unit)
        findings = tuple(item for finding in ast_findings for item in (finding, _baseline_eval(finding)))
        groups = _exact_groups(findings)
        self.assertEqual(len(groups), 2)
        validation = {item.finding_id: _strong() for item in findings}
        policy = DecisionEngine().evaluate(findings, validation_results=validation)
        result = self.engine.propose(
            unit, findings, validation_results=validation, policy_result=policy,
            reconciliation={"exact_duplicate_groups": groups, "assessment_disagreements": []},
        )
        self.assertEqual(len(result["proposals"]), 2)
        self.assertEqual({tuple(item["finding_ids"]) for item in result["proposals"]},
                         {tuple(sorted(group["finding_ids"])) for group in groups})

    def test_malformed_constituent_group_blocks_the_whole_overlapping_component(self):
        unit = SourceUnit('eval("1")', "src/incomplete-component.py", "commit-incomplete-component")
        ast_finding = self.detector.detect(unit)[0]
        baseline = _baseline_eval(ast_finding)
        bandit = _bandit_eval(ast_finding)
        findings = (ast_finding, baseline, bandit)
        valid_groups = _exact_groups(findings)
        invalid = {**valid_groups[0], "finding_ids": [*valid_groups[0]["finding_ids"], "f_ghost"]}
        groups = [*valid_groups[1:], invalid]
        validation = {item.finding_id: _strong() for item in findings}
        policy = DecisionEngine().evaluate(findings, validation_results=validation)
        result = self.engine.propose(
            unit, findings, validation_results=validation, policy_result=policy,
            reconciliation={"exact_duplicate_groups": groups, "assessment_disagreements": []},
        )
        self.assertEqual(len(result["proposals"]), 1)
        proposal = result["proposals"][0]
        self.assertEqual(proposal["finding_ids"], sorted(item.finding_id for item in findings))
        self.assertIsNone(proposal["patch"])
        self.assertIn("INCOMPLETE_DUPLICATE_GROUP_METADATA", proposal["reason_codes"])
        self.assertIn("f_ghost", proposal["unresolved_finding_ids"])

    def test_different_operations_or_source_revisions_cannot_consolidate_safely(self):
        unit = SourceUnit('eval("1")\nexec("x=1")', "src/different-ops.py", "commit-ops")
        eval_finding, exec_finding = self.detector.detect(unit)
        fake_group = {
            "group_id": "corr_" + "9" * 24, "relationship_type": "EXACT_DUPLICATE",
            "finding_ids": [eval_finding.finding_id, exec_finding.finding_id],
            "source_identity": {"file": unit.file, "commit_sha": unit.commit_sha, "source_hash": unit.source_hash},
            "operation_fingerprints": ["python:eval"],
        }
        validation = {item.finding_id: _strong() for item in (eval_finding, exec_finding)}
        policy = DecisionEngine().evaluate((eval_finding, exec_finding), validation_results=validation)
        result = self.engine.propose(
            unit, (eval_finding, exec_finding), validation_results=validation,
            policy_result=policy, reconciliation={"exact_duplicate_groups": [fake_group], "assessment_disagreements": []},
        )
        self.assertEqual(len(result["proposals"]), 1)
        self.assertIsNone(result["proposals"][0]["patch"])
        self.assertIn("INCOMPLETE_DUPLICATE_GROUP_METADATA", result["proposals"][0]["reason_codes"])

        current_source = SourceUnit('eval("1")', unit.file, "commit-current")
        other_source = SourceUnit('eval("1")', unit.file, "commit-other")
        current_finding = self.detector.detect(current_source)[0]
        other_finding = self.detector.detect(other_source)[0]
        cross_revision = {
            "group_id": "corr_" + "7" * 24, "relationship_type": "EXACT_DUPLICATE",
            "finding_ids": [current_finding.finding_id, other_finding.finding_id],
            "source_identity": {"file": unit.file, "commit_sha": current_source.commit_sha,
                                "source_hash": current_source.source_hash},
            "operation_fingerprints": ["python:eval"],
        }
        cross_findings = (current_finding, other_finding)
        cross_validation = {item.finding_id: _strong() for item in cross_findings}
        cross_policy = DecisionEngine().evaluate(cross_findings, validation_results=cross_validation)
        cross_result = self.engine.propose(
            current_source, cross_findings, validation_results=cross_validation,
            policy_result=cross_policy,
            reconciliation={"exact_duplicate_groups": [cross_revision], "assessment_disagreements": []},
        )
        self.assertIsNone(cross_result["proposals"][0]["patch"])
        self.assertIn("INCOMPLETE_DUPLICATE_GROUP_METADATA", cross_result["proposals"][0]["reason_codes"])

    def test_standalone_policy_contract_required_before_patch_authorization(self):
        unit = SourceUnit('eval("42")', "src/policy-boundary.py", "commit-policy-boundary")
        finding = self.detector.detect(unit)[0]
        valid = _policy(finding)
        cases = []
        missing_version = copy.deepcopy(valid); del missing_version["policy_version"]
        cases.append(("missing version", missing_version))
        empty_version = copy.deepcopy(valid); empty_version["policy_version"] = ""
        cases.append(("empty version", empty_version))
        missing_finding = copy.deepcopy(valid); del missing_finding["decisions"][finding.finding_id]["finding_id"]
        cases.append(("missing finding", missing_finding))
        mismatched_finding = copy.deepcopy(valid); mismatched_finding["decisions"][finding.finding_id]["finding_id"] = "f_" + "0" * 24
        cases.append(("mismatched finding", mismatched_finding))
        for label, policy in cases:
            with self.subTest(case=label):
                proposal = self.engine.propose(
                    unit, (finding,), validation_results={finding.finding_id: _strong()}, policy_result=policy,
                )["proposals"][0]
                self.assertIsNone(proposal["patch"])
                self.assertIn("INCOMPLETE_POLICY_METADATA", proposal["reason_codes"])
                self.assertTrue(proposal["safer_approach"])
        accepted = self.engine.propose(
            unit, (finding,), validation_results={finding.finding_id: _strong()}, policy_result=valid,
        )["proposals"][0]
        self.assertEqual(accepted["status"], "PATCH_SYNTAX_VALIDATED")
        future_version = copy.deepcopy(valid)
        future_version["policy_version"] = "3.4.0"
        future_version["decisions"][finding.finding_id]["policy_version"] = "3.4.0"
        future = self.engine.propose(
            unit, (finding,), validation_results={finding.finding_id: _strong()}, policy_result=future_version,
        )["proposals"][0]
        self.assertEqual(future["policy_version"], "3.4.0")
        self.assertEqual(future["status"], "PATCH_SYNTAX_VALIDATED")

    def test_disagreement_reason_precedence_is_order_independent(self):
        unit = SourceUnit('eval("42")', "src/disagreement-order.py", "commit-disagreement-order")
        finding = self.detector.detect(unit)[0]
        complete = self._valid_disagreement(finding.finding_id, "f_" + "a" * 24)
        malformed_record = {"finding_ids": [finding.finding_id, "f_" + "b" * 24]}
        inputs = [
            [*complete["assessment_disagreements"], malformed_record],
            [malformed_record, *complete["assessment_disagreements"]],
        ]
        outputs = []
        for records in inputs:
            reconciliation = {**complete, "assessment_disagreements": records}
            outputs.append(self.engine.propose(
                unit, (finding,), validation_results={finding.finding_id: _strong()},
                reconciliation=reconciliation, policy_result=_policy(finding),
            ))
        self.assertEqual(outputs[0], outputs[1])
        proposal = outputs[0]["proposals"][0]
        self.assertIsNone(proposal["patch"])
        self.assertIn("INCOMPLETE_DISAGREEMENT_METADATA", proposal["reason_codes"])

    def test_potential_relationships_remain_separate(self):
        unit = SourceUnit("eval('42')\neval('43')", "src/potential.py", "commit-test")
        findings = self.detector.detect(unit)
        validations = {item.finding_id: _strong() for item in findings}
        policies = {item.finding_id: _policy(item)["decisions"][item.finding_id] for item in findings}
        result = self.engine.propose(unit, findings, validation_results=validations,
                                     reconciliation={"potential_relationships": [{"group_id": "corr_p", "finding_ids": [item.finding_id for item in findings]}]},
                                     policy_result={"schema_version": "1.0", "policy_version": "2.6.1", "decisions": policies})
        self.assertEqual(len(result["proposals"]), 2)

    def test_stable_proposal_and_patch_ids(self):
        _, _, first = self._run('x = eval("7")')
        _, _, second = self._run('x = eval("7")')
        self.assertEqual(first, second)
        self.assertEqual(first["proposals"][0]["patch"]["patch_id"], second["proposals"][0]["patch"]["patch_id"])

    def test_patch_validator_exception_is_explicit_manual_review(self):
        class BrokenValidator:
            def validate(self, *_args, **_kwargs):
                raise RuntimeError("synthetic validator failure")

        unit = SourceUnit('eval("8")', "src/validator-failure.py", "commit-validator-failure")
        finding = self.detector.detect(unit)[0]
        validation = {finding.finding_id: _strong()}
        result = RemediationEngine(BrokenValidator()).propose(
            unit, (finding,), validation_results=validation,
            policy_result=DecisionEngine().evaluate((finding,), validation_results=validation),
        )
        proposal = result["proposals"][0]
        self.assertEqual(proposal["status"], "MANUAL_REVIEW_REQUIRED")
        self.assertEqual(proposal["patch_validation"]["status"], "MANUAL_REVIEW_REQUIRED")
        self.assertIn("PATCH_VALIDATOR_ERROR: RuntimeError", proposal["patch_validation"]["reasons"])

    @staticmethod
    def _valid_disagreement(left, right, group_id="corr_" + "a" * 24):
        relation = {"group_id": group_id, "finding_ids": [left, right],
                    "relationship_type": "POTENTIALLY_RELATED"}
        return {
            "potential_relationships": [relation],
            "assessment_disagreements": [{
                "disagreement_id": "dis_" + "b" * 24,
                "relationship_group_id": group_id,
                "finding_ids": [left, right],
                "differences": {"status": {left: "SUPPORTED", right: "INCONCLUSIVE"}},
            }],
            "finding_relationships": {
                left: [{"group_id": group_id, "relationship_type": "POTENTIALLY_RELATED"}],
                right: [{"group_id": group_id, "relationship_type": "POTENTIALLY_RELATED"}],
            },
        }

    def test_disagreement_data_independently_blocks_patches_and_preserves_inputs(self):
        unit = SourceUnit('eval("42")', "src/conflict.py", "commit-conflict")
        finding = self.detector.detect(unit)[0]
        peer = "f_peer"
        reconciliation = self._valid_disagreement(finding.finding_id, peer)
        validation = _strong()
        policy = DecisionEngine().evaluate((finding,), validation_results={finding.finding_id: validation})
        snapshots = copy.deepcopy((finding, validation, policy, reconciliation))
        result = self.engine.propose(unit, (finding,), validation_results={finding.finding_id: validation},
                                     reconciliation=reconciliation, policy_result=policy)
        proposal = result["proposals"][0]
        self.assertIsNone(proposal["patch"])
        self.assertIsNone(proposal["patch_validation"])
        self.assertEqual(proposal["status"], "MANUAL_REVIEW_REQUIRED")
        self.assertIn("ASSESSMENT_DISAGREEMENT_PRESENT", proposal["reason_codes"])
        self.assertEqual(copy.deepcopy((finding, validation, policy, reconciliation)), snapshots)

    def test_conflict_membership_blocks_implicated_but_not_unrelated_finding(self):
        source = 'first = eval("1")\nsecond = eval("2")\n'
        unit = SourceUnit(source, "src/scope.py", "commit-scope")
        first, second = self.detector.detect(unit)
        external = "f_external"
        reconciliation = self._valid_disagreement(first.finding_id, external)
        validation = {item.finding_id: _strong() for item in (first, second)}
        policy = DecisionEngine().evaluate((first, second), validation_results=validation)
        result = self.engine.propose(unit, (first, second), validation_results=validation,
                                     reconciliation=reconciliation, policy_result=policy)
        by_id = {item["finding_id"]: item for item in result["proposals"]}
        self.assertIsNone(by_id[first.finding_id]["patch"])
        self.assertIn("ASSESSMENT_DISAGREEMENT_PRESENT", by_id[first.finding_id]["reason_codes"])
        self.assertIsNotNone(by_id[second.finding_id]["patch"])

    def test_group_membership_alone_resolves_candidate_to_incomplete_conflict(self):
        unit = SourceUnit('eval("42")', "src/group-conflict.py", "commit-group")
        finding = self.detector.detect(unit)[0]
        peer, other = "f_peer_a", "f_peer_b"
        group_id = "corr_" + "c" * 24
        reconciliation = {
            "potential_relationships": [{"group_id": group_id, "finding_ids": [finding.finding_id, peer],
                                          "relationship_type": "POTENTIALLY_RELATED"}],
            "assessment_disagreements": [{
                "disagreement_id": "dis_" + "d" * 24,
                "relationship_group_id": group_id,
                "finding_ids": [peer, other],
                "differences": {"status": {peer: "SUPPORTED", other: "INCONCLUSIVE"}},
            }],
            "finding_relationships": {
                finding.finding_id: [{"group_id": group_id, "relationship_type": "POTENTIALLY_RELATED"}],
                peer: [{"group_id": group_id, "relationship_type": "POTENTIALLY_RELATED"}],
            },
        }
        result = self.engine.propose(unit, (finding,), validation_results={finding.finding_id: _strong()},
                                     reconciliation=reconciliation, policy_result=DecisionEngine().evaluate(
                                         (finding,), validation_results={finding.finding_id: _strong()}))
        proposal = result["proposals"][0]
        self.assertIsNone(proposal["patch"])
        self.assertIn("INCOMPLETE_DISAGREEMENT_METADATA", proposal["reason_codes"])

    def test_incomplete_or_unresolvable_disagreement_metadata_fails_closed(self):
        unit = SourceUnit('eval("42")', "src/incomplete.py", "commit-incomplete")
        finding = self.detector.detect(unit)[0]
        incomplete = {
            "potential_relationships": [{
                "group_id": "corr_" + "e" * 24, "finding_ids": [finding.finding_id, "f_peer"],
            }],
            "assessment_disagreements": [{"finding_ids": [finding.finding_id, "f_peer"]}],
        }
        malformed = {"assessment_disagreements": [object()]}
        policy = DecisionEngine().evaluate((finding,), validation_results={finding.finding_id: _strong()})
        proposal = self.engine.propose(
            unit, (finding,), validation_results={finding.finding_id: _strong()},
            reconciliation=incomplete, policy_result=policy,
        )["proposals"][0]
        self.assertIsNone(proposal["patch"])
        self.assertIn("INCOMPLETE_DISAGREEMENT_METADATA", proposal["reason_codes"])
        orphan_result = self.engine.propose(
            unit, (finding,), validation_results={finding.finding_id: _strong()},
            reconciliation=malformed, policy_result=policy,
        )
        self.assertEqual(orphan_result["proposals"][0]["status"], "PATCH_SYNTAX_VALIDATED")
        self.assertEqual(orphan_result["unscoped_reconciliation_diagnostics"][0]["reason"],
                         "MALFORMED_ASSESSMENT_DISAGREEMENT_RECORD")

    def test_malformed_orphan_relationship_records_do_not_block_unrelated_patch(self):
        unit = SourceUnit('value = eval("42")\n', "src/orphan-relationship.py", "commit-orphan-rel")
        finding = self.detector.detect(unit)[0]
        policy = _policy(finding)
        malformed_records = (
            None,
            {"unexpected": "shape"},
            {"group_id": "corr_" + "1" * 24, "finding_ids": finding.finding_id},
            object(),
        )
        reconciliation = {"potential_relationships": list(malformed_records),
                          "assessment_disagreements": []}
        snapshot = copy.deepcopy((finding, {
            "potential_relationships": reconciliation["potential_relationships"][:3],
            "assessment_disagreements": [],
        }))
        result = self.engine.propose(
            unit, (finding,), validation_results={finding.finding_id: _strong()},
            policy_result=policy, reconciliation=reconciliation,
        )
        self.assertEqual(result["proposals"][0]["status"], "PATCH_SYNTAX_VALIDATED")
        self.assertEqual(len(result["unscoped_reconciliation_diagnostics"]), len(malformed_records))
        self.assertEqual((finding, {
            "potential_relationships": reconciliation["potential_relationships"][:3],
            "assessment_disagreements": [],
        }), snapshot)
        self.assertIs(reconciliation["potential_relationships"][3], malformed_records[3])

    def test_orphan_reconciliation_diagnostics_are_preserved_without_findings(self):
        unit = SourceUnit("pass\n", "src/no-findings.py", "commit-no-findings")
        reconciliation = {
            "potential_relationships": [None],
            "assessment_disagreements": [None],
        }
        snapshot = copy.deepcopy(reconciliation)
        first = self.engine.propose(unit, (), reconciliation=reconciliation)
        second = self.engine.propose(unit, (), reconciliation=reconciliation)
        self.assertEqual(first, second)
        self.assertEqual(first["proposals"], [])
        self.assertEqual(len(first["unscoped_reconciliation_diagnostics"]), 2)
        self.assertEqual(len(first["reconciliation_diagnostics"]), 2)
        json.dumps(first, sort_keys=True, allow_nan=False)
        self.assertEqual(reconciliation, snapshot)

    def test_malformed_relationship_with_reliable_membership_blocks_only_affected_component(self):
        unit = SourceUnit('affected = eval("1")\nunrelated = eval("2")\n',
                          "src/malformed-scoped.py", "commit-malformed-scoped")
        affected, unrelated = self.detector.detect(unit)
        malformed = {
            "group_id": "corr_" + "2" * 24,
            "finding_ids": [affected.finding_id],
            "relationship_type": "POTENTIALLY_RELATED",
            # The member list is incomplete, but its supplied finding is still
            # an unambiguous membership.
        }
        reconciliation = {"potential_relationships": [malformed], "assessment_disagreements": []}
        findings = (affected, unrelated)
        policy = DecisionEngine().evaluate(findings, validation_results={item.finding_id: _strong() for item in findings})
        result = self.engine.propose(
            unit, findings, validation_results={item.finding_id: _strong() for item in findings},
            policy_result=policy, reconciliation=reconciliation,
        )
        by_id = {item["finding_id"]: item for item in result["proposals"]}
        self.assertIsNone(by_id[affected.finding_id]["patch"])
        self.assertIn("INCOMPLETE_DISAGREEMENT_METADATA", by_id[affected.finding_id]["reason_codes"])
        self.assertIsNotNone(by_id[unrelated.finding_id]["patch"])
        diagnostic = next(item for item in result["reconciliation_diagnostics"]
                          if item["source_field"] == "potential_relationships")
        self.assertEqual(diagnostic["affected_finding_ids"], [affected.finding_id])

    def test_explicit_reconciliation_stage_error_remains_globally_fail_closed(self):
        unit = SourceUnit('first = eval("1")\nsecond = eval("2")\n',
                          "src/reconciliation-error.py", "commit-reconciliation-error")
        findings = self.detector.detect(unit)
        policy = DecisionEngine().evaluate(findings, validation_results={item.finding_id: _strong() for item in findings})
        reconciliation = {"status": "ERROR", "error_type": "RuntimeError",
                          "message": "synthetic correlator failure"}
        snapshot = copy.deepcopy((findings, reconciliation))
        result = self.engine.propose(
            unit, findings, validation_results={item.finding_id: _strong() for item in findings},
            policy_result=policy, reconciliation=reconciliation,
        )
        self.assertTrue(all(item["patch"] is None for item in result["proposals"]))
        self.assertTrue(all("INCOMPLETE_DISAGREEMENT_METADATA" in item["reason_codes"]
                            for item in result["proposals"]))
        self.assertTrue(any(item["reason"] == "RECONCILIATION_STAGE_ERROR"
                            for item in result["reconciliation_diagnostics"]))
        self.assertEqual(copy.deepcopy((findings, reconciliation)), snapshot)

    def test_mixed_disagreement_orphan_and_stage_error_outputs_are_order_independent(self):
        unit = SourceUnit('conflicted = eval("1")\nfree = eval("2")\n',
                          "src/mixed-reconciliation.py", "commit-mixed-reconciliation")
        conflicted, free = self.detector.detect(unit)
        valid = self._valid_disagreement(conflicted.finding_id, "f_" + "b" * 24)
        malformed_orphan = None
        findings = (conflicted, free)
        validations = {item.finding_id: _strong() for item in findings}
        policy = DecisionEngine().evaluate(findings, validation_results=validations)

        def run(relations, disagreements, *, stage_error=False):
            metadata = {
                "potential_relationships": relations,
                "assessment_disagreements": disagreements,
                "finding_relationships": valid["finding_relationships"],
            }
            if stage_error:
                metadata["status"] = "ERROR"
                metadata["error_type"] = "RuntimeError"
            return self.engine.propose(unit, findings, validation_results=validations,
                                       policy_result=policy, reconciliation=metadata)

        ordinary = [run([*valid["potential_relationships"], malformed_orphan],
                        [*valid["assessment_disagreements"], malformed_orphan]),
                    run([malformed_orphan, *valid["potential_relationships"]],
                        [malformed_orphan, *valid["assessment_disagreements"]])]
        self.assertEqual(ordinary[0], ordinary[1])
        ordinary_by_id = {item["finding_id"]: item for item in ordinary[0]["proposals"]}
        self.assertIsNone(ordinary_by_id[conflicted.finding_id]["patch"])
        self.assertIsNotNone(ordinary_by_id[free.finding_id]["patch"])
        self.assertTrue(ordinary[0]["unscoped_reconciliation_diagnostics"])

        failed = [run([*valid["potential_relationships"], malformed_orphan],
                      [*valid["assessment_disagreements"], malformed_orphan], stage_error=True),
                  run([malformed_orphan, *valid["potential_relationships"]],
                      [malformed_orphan, *valid["assessment_disagreements"]], stage_error=True)]
        self.assertEqual(failed[0], failed[1])
        self.assertTrue(all(item["patch"] is None for item in failed[0]["proposals"]))

    def test_exact_duplicate_group_cannot_hide_conflict_on_one_member(self):
        unit = SourceUnit('eval("42")', "src/duplicate-conflict.py", "commit-dup-conflict")
        ast_finding = self.detector.detect(unit)[0]
        duplicate = _baseline_eval(ast_finding)
        peer = "f_peer"
        group_id = "corr_" + "f" * 24
        conflict_group_id = "corr_" + "1" * 24
        reconciliation = {
            "exact_duplicate_groups": _exact_groups((ast_finding, duplicate)),
            "potential_relationships": [{"group_id": conflict_group_id,
                                         "finding_ids": [duplicate.finding_id, peer],
                                         "relationship_type": "POTENTIALLY_RELATED"}],
            "assessment_disagreements": [{
                "disagreement_id": "dis_" + "2" * 24,
                "relationship_group_id": conflict_group_id,
                "finding_ids": [duplicate.finding_id, peer],
                "differences": {"status": {duplicate.finding_id: "SUPPORTED", peer: "INCONCLUSIVE"}},
            }],
            "finding_relationships": {
                ast_finding.finding_id: [{"group_id": group_id, "relationship_type": "EXACT_DUPLICATE"}],
                duplicate.finding_id: [
                    {"group_id": group_id, "relationship_type": "EXACT_DUPLICATE"},
                    {"group_id": conflict_group_id, "relationship_type": "POTENTIALLY_RELATED"},
                ],
                peer: [{"group_id": conflict_group_id, "relationship_type": "POTENTIALLY_RELATED"}],
            },
        }
        findings = (ast_finding, duplicate)
        validations = {item.finding_id: _strong() for item in findings}
        policy = DecisionEngine().evaluate(findings, validation_results=validations)
        result = self.engine.propose(unit, findings, validation_results=validations,
                                     reconciliation=reconciliation, policy_result=policy)
        self.assertEqual(len(result["proposals"]), 1)
        self.assertEqual(set(result["proposals"][0]["finding_ids"]), {item.finding_id for item in findings})
        self.assertIsNone(result["proposals"][0]["patch"])
        self.assertIn("ASSESSMENT_DISAGREEMENT_PRESENT", result["proposals"][0]["reason_codes"])

    def test_eval_constant_whitelist_preserves_value_and_type_deterministically(self):
        constants = (
            "123", "3.25", repr("quote ' and \" plus\nnewline"), "b'bytes\\x21'",
            repr("Unicode π and 雪"), repr("backslash \\ and escaped quote \""), repr(""),
            "True", "False", "None",
        )
        for inner in constants:
            with self.subTest(inner=inner):
                unit = SourceUnit(f"result = eval({inner!r})\n", "src/constants.py", "commit-constants")
                finding = self.detector.detect(unit)[0]
                validation = {finding.finding_id: _strong()}
                policy = DecisionEngine().evaluate((finding,), validation_results=validation)
                first = self.engine.propose(unit, (finding,), validation_results=validation, policy_result=policy)
                second = self.engine.propose(unit, (finding,), validation_results=validation, policy_result=policy)
                proposal = first["proposals"][0]
                self.assertEqual(proposal, second["proposals"][0])
                self.assertEqual(proposal["status"], "PATCH_SYNTAX_VALIDATED")
                added = next(line[1:] for line in proposal["patch"]["unified_diff"].splitlines() if line.startswith("+result = "))
                transformed = ast.parse(added, mode="exec").body[0].value
                inner_value = ast.parse(inner, mode="eval").body
                self.assertIs(type(transformed.value), type(inner_value.value))
                self.assertEqual(transformed.value, inner_value.value)

    def test_unsupported_eval_expressions_and_shadowed_eval_never_patch(self):
        unsupported = ("...", "1e999", "1j", "f()", "obj.value", "name", "1 + 2", "-1",
                       "[x for x in xs]", "1; 2")
        for inner in unsupported:
            with self.subTest(inner=inner):
                unit = SourceUnit(f"eval({inner!r})", "src/rejected.py", "commit-rejected")
                finding = self.detector.detect(unit)[0]
                validation = {finding.finding_id: _strong()}
                proposal = self.engine.propose(
                    unit, (finding,), validation_results=validation,
                    policy_result=DecisionEngine().evaluate((finding,), validation_results=validation),
                )["proposals"][0]
                self.assertIsNone(proposal["patch"])

        shadowed_source = 'eval = lambda value: value\nresult = eval("42")\n'
        shadowed_unit = SourceUnit(shadowed_source, "src/shadowed.py", "commit-shadowed")
        self.assertEqual(self.detector.detect(shadowed_unit), ())
        line = shadowed_source.splitlines()[1]
        evidence = Evidence(2, 2, line, "ast_context", {
            "rule_id": "builtin_eval", "qualified_api": "builtins.eval",
            "call_location": {"start_line": 2, "end_line": 2, "start_column": 9, "end_column": len(line)},
        })
        forged = Finding(
            file=shadowed_unit.file, commit_sha=shadowed_unit.commit_sha, source_hash=shadowed_unit.source_hash,
            start_line=2, end_line=2, category="Dynamic execution", title="Built-in eval call",
            evidence=evidence, detector_id="ast_context:builtin_eval",
            detector_metadata={"rule_id": "builtin_eval"},
        )
        validation = {forged.finding_id: _strong()}
        result = self.engine.propose(
            shadowed_unit, (forged,), validation_results=validation,
            policy_result=DecisionEngine().evaluate((forged,), validation_results=validation),
        )
        self.assertIsNone(result["proposals"][0]["patch"])


class RemediationOrchestratorTests(unittest.TestCase):
    class Detector:
        detector_id = "synthetic"

        def __init__(self, finding):
            self.finding = finding

        def detect(self, _source):
            return (self.finding,)

    class StrongValidator:
        validator_id = "synthetic_strong"

        def validate(self, _source, _finding):
            return _strong()

    class BrokenRemediation:
        engine_id = "broken"

        def propose(self, *args, **kwargs):
            return object()

    class BrokenCorrelator:
        correlator_id = "broken_correlator"

        def correlate(self, *args, **kwargs):
            return {"assessment_disagreements": [object()]}

    def test_real_ast_os_system_finding_resolves_rule_and_conflict_blocks_patch(self):
        unit = SourceUnit('import os\nos.system("echo " + value)\n', "src/os_call.py", "commit-os")
        orchestrator = AnalysisOrchestrator()
        report = orchestrator.analyze(unit, AnalysisOptions(
            run_bandit=False,
            run_ast_context=True,
            run_evidence_validation=True,
            run_finding_reconciliation=True,
            run_decision_policy=True,
            run_remediation=True,
        ))
        ast_finding = next(item for item in report.findings if item.title == "os.system call")
        self.assertEqual(ast_finding.detector_id, "ast_context:os_system")
        self.assertEqual(ast_finding.evidence.detector_id, "ast_context")
        self.assertEqual(ast_finding.evidence.ast_evidence_dict()["rule_id"], "os_system")
        self.assertEqual(ast_finding.detector_metadata["rule_id"], "os_system")
        proposal = next(item for item in report.metadata["remediation"]["proposals"]
                        if item["detector_id"] == ast_finding.detector_id)
        self.assertIn(ast_finding.finding_id, proposal["finding_ids"])
        self.assertEqual(proposal["rule_id"], "os_system")
        self.assertEqual(proposal["status"], "MANUAL_REVIEW_REQUIRED")
        self.assertIn("ASSESSMENT_DISAGREEMENT_PRESENT", proposal["reason_codes"])
        self.assertIsNone(proposal["patch"])
        self.assertIsInstance(report.to_json(), str)

    def test_remediation_option_is_disabled_by_default_and_can_run(self):
        unit = SourceUnit('eval("1")', "src/app.py", "commit")
        finding = ASTContextDetector().detect(unit)[0]
        orchestrator = AnalysisOrchestrator(
            custom_detector=self.Detector(finding), ast_detector=self.Detector(finding),
            validator=self.StrongValidator(), decision_engine=DecisionEngine(),
        )
        self.assertFalse(AnalysisOptions().run_remediation)
        plain = orchestrator.analyze(unit, AnalysisOptions(run_bandit=False, run_ast_context=False))
        self.assertNotIn("remediation", plain.metadata)
        enabled = orchestrator.analyze(unit, AnalysisOptions(
            run_bandit=False, run_ast_context=False, run_evidence_validation=True,
            run_decision_policy=True, run_remediation=True,
        ))
        self.assertIn("remediation", enabled.metadata)
        self.assertEqual(enabled.metadata["remediation"]["proposals"][0]["status"], "PATCH_SYNTAX_VALIDATED")

    def test_remediation_failure_does_not_erase_prior_metadata(self):
        unit = SourceUnit('eval("1")', "src/app.py", "commit")
        finding = ASTContextDetector().detect(unit)[0]
        orchestrator = AnalysisOrchestrator(
            custom_detector=self.Detector(finding), ast_detector=self.Detector(finding),
            validator=self.StrongValidator(), decision_engine=DecisionEngine(),
            remediation_engine=self.BrokenRemediation(),
        )
        report = orchestrator.analyze(unit, AnalysisOptions(
            run_bandit=False, run_ast_context=False, run_evidence_validation=True,
            run_decision_policy=True, run_remediation=True,
        ))
        self.assertEqual(report.findings, (finding,))
        self.assertIn("validation_results", report.metadata)
        self.assertIn("decision_policy", report.metadata)
        self.assertEqual(report.metadata["remediation"]["status"], "ERROR")
        self.assertIsInstance(report.to_json(), str)

    def test_reconciliation_failure_fails_closed_for_remediation(self):
        unit = SourceUnit('eval("1")', "src/app.py", "commit")
        finding = ASTContextDetector().detect(unit)[0]
        orchestrator = AnalysisOrchestrator(
            custom_detector=self.Detector(finding), ast_detector=self.Detector(finding),
            validator=self.StrongValidator(), finding_correlator=self.BrokenCorrelator(),
            decision_engine=DecisionEngine(),
        )
        report = orchestrator.analyze(unit, AnalysisOptions(
            run_bandit=False, run_ast_context=False, run_evidence_validation=True,
            run_finding_reconciliation=True, run_decision_policy=True, run_remediation=True,
        ))
        self.assertEqual(report.metadata["finding_reconciliation"]["status"], "ERROR")
        self.assertEqual(report.metadata["decision_policy"]["decisions"][finding.finding_id]["outcome"], "HUMAN_REVIEW")
        proposal = report.metadata["remediation"]["proposals"][0]
        self.assertIsNone(proposal["patch"])
        self.assertIn("INCOMPLETE_DISAGREEMENT_METADATA", proposal["reason_codes"])
        self.assertIn("validation_results", report.metadata)
        self.assertEqual(report.findings, (finding,))


if __name__ == "__main__":
    unittest.main()
