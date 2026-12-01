import logging
import unittest

from phase2.detectors.ast_context import ASTContextDetector, ASTDetectorError
from phase2.models import Decision, EvidenceGrade, SourceUnit
from phase2.orchestrator import AnalysisOptions, AnalysisOrchestrator


def analyze(source: str):
    return ASTContextDetector().detect(SourceUnit(source, "synthetic.py", "synthetic-commit"))


class ASTContextDetectorTests(unittest.TestCase):
    def test_detects_builtin_eval_and_exec(self):
        findings = analyze("result = eval(value)\nexec(program)\n")
        self.assertEqual({finding.title for finding in findings}, {"Built-in eval call", "Built-in exec call"})
        self.assertEqual({finding.evidence.ast_evidence["qualified_api"] for finding in findings},
                         {"builtins.eval", "builtins.exec"})

    def test_distinguishes_imagemath_eval_from_builtin_eval(self):
        findings = analyze("from PIL import ImageMath as IM\nIM.eval(expression)\neval(expression)\n")
        self.assertEqual(len(findings), 2)
        by_api = {finding.evidence.ast_evidence["qualified_api"]: finding for finding in findings}
        self.assertEqual(set(by_api), {"PIL.ImageMath.eval", "builtins.eval"})
        self.assertEqual(by_api["PIL.ImageMath.eval"].title, "PIL ImageMath.eval call")

    def test_detects_multiline_subprocess_popen_shell_true_with_full_range(self):
        source = "import subprocess\nsubprocess.Popen(\n    command,\n    shell=True,\n)\n"
        findings = analyze(source)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.title, "Subprocess call with shell=True")
        self.assertEqual((finding.start_line, finding.end_line), (2, 5))
        self.assertEqual(finding.evidence.ast_evidence["keyword_arguments"]["shell"], True)
        self.assertEqual(finding.evidence.excerpt, "subprocess.Popen(\n    command,\n    shell=True,\n)")

    def test_subprocess_shell_false_is_not_reported(self):
        self.assertEqual(analyze("import subprocess\nsubprocess.run(command, shell=False)\n"), ())

    def test_resolves_common_explicit_import_aliases(self):
        source = (
            "import subprocess as sp\n"
            "from os import system as run_shell\n"
            "from pickle import loads as decode\n"
            "from builtins import eval as evaluate\n"
            "sp.Popen(command, shell=True)\n"
            "run_shell(command)\n"
            "decode(payload)\n"
            "evaluate(value)\n"
        )
        findings = analyze(source)
        self.assertEqual({finding.evidence.ast_evidence["qualified_api"] for finding in findings},
                         {"subprocess.Popen", "os.system", "pickle.loads", "builtins.eval"})

    def test_shadowed_imagemath_import_alias_is_not_classified(self):
        source = "from PIL import ImageMath as IM\ndef f(IM):\n    IM.eval(expr)\n"
        self.assertEqual(analyze(source), ())

    def test_shadowed_subprocess_module_alias_is_not_classified(self):
        source = "import subprocess as sp\ndef f(sp):\n    sp.Popen(cmd, shell=True)\n"
        self.assertEqual(analyze(source), ())

    def test_import_inside_one_function_does_not_leak_to_another_function(self):
        source = (
            "def first():\n"
            "    import subprocess as sp\n"
            "def second():\n"
            "    sp.Popen(cmd, shell=True)\n"
        )
        self.assertEqual(analyze(source), ())

    def test_import_inside_one_class_does_not_leak_to_another_class(self):
        source = (
            "class First:\n"
            "    import subprocess as sp\n"
            "class Second:\n"
            "    sp.Popen(cmd, shell=True)\n"
        )
        self.assertEqual(analyze(source), ())

    def test_local_rebinding_shadows_previously_imported_alias_throughout_scope(self):
        source = "import subprocess as sp\ndef f():\n    sp.Popen(cmd, shell=True)\n    sp = fake\n"
        self.assertEqual(analyze(source), ())

    def test_exception_handler_binding_shadows_imported_alias(self):
        source = (
            "from PIL import ImageMath as IM\n"
            "def f():\n"
            "    try:\n"
            "        work()\n"
            "    except Exception as IM:\n"
            "        IM.eval(expr)\n"
        )
        self.assertEqual(analyze(source), ())

    def test_unshadowed_local_imported_alias_is_detected(self):
        source = "def f():\n    import subprocess as sp\n    sp.Popen(cmd, shell=True)\n"
        findings = analyze(source)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence.ast_evidence["qualified_api"], "subprocess.Popen")

    def test_direct_import_alias_is_suppressed_when_parameter_shadows_it(self):
        source = "from subprocess import Popen as launch\ndef f(launch):\n    launch(cmd, shell=True)\n"
        self.assertEqual(analyze(source), ())

    def test_does_not_assume_arbitrary_attribute_eval_is_builtin(self):
        self.assertEqual(analyze("obj.eval(value)\nother.eval(value)\n"), ())

    def test_detects_os_system(self):
        findings = analyze("import os\nos.system(command)\n")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence.ast_evidence["qualified_api"], "os.system")

    def test_detects_pickle_deserialization(self):
        findings = analyze("import pickle as p\nvalue = p.loads(payload)\n")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, "Pickle deserialization call")
        self.assertEqual(findings[0].evidence.ast_evidence["qualified_api"], "pickle.loads")

    def test_sensitive_value_logging_is_explicitly_heuristic(self):
        findings = analyze('logger.info("login password=%s", user_password)\n')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, "Possible sensitive value passed to output")
        ast_evidence = findings[0].evidence.ast_evidence
        self.assertEqual(list(ast_evidence["sensitive_identifiers"]), ["user_password"])
        self.assertIn("Identifier-name heuristic only", ast_evidence["heuristic_limitation"])

    def test_directly_imported_standard_logging_methods_are_recognized(self):
        source = "from logging import info as log_info, warning as log_warning\nlog_info(password)\nlog_warning(api_key)\n"
        findings = analyze(source)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.evidence.ast_evidence["qualified_api"].startswith("logging.") for f in findings))

    def test_logging_getlogger_call_shape_is_recognized_narrowly(self):
        source = "import logging as log\nlog.getLogger().info(password)\n"
        findings = analyze(source)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence.ast_evidence["qualified_api"], "logging.info")

    def test_arbitrary_two_part_logging_heuristic_is_disclosed(self):
        findings = analyze("anything.error(token)\n")
        self.assertEqual(len(findings), 1)
        self.assertIn("receiver object is not semantically resolved",
                      findings[0].evidence.ast_evidence["sink_resolution_heuristic"])

    def test_ignores_commented_out_dangerous_statements(self):
        findings = analyze("# eval(untrusted)\n# os.system(command)\n# pickle.loads(payload)\n")
        self.assertEqual(findings, ())

    def test_enclosing_function_and_class_are_preserved(self):
        source = "class Worker:\n    def run(self, value):\n        return eval(value)\n"
        finding = analyze(source)[0]
        ast_evidence = finding.evidence.ast_evidence
        self.assertEqual(ast_evidence["enclosing_class"], "Worker")
        self.assertEqual(ast_evidence["enclosing_function"], "run")

    def test_function_decorator_call_uses_enclosing_scope_context(self):
        finding = analyze("@eval('decorator expression')\ndef decorated():\n    pass\n")[0]
        self.assertIsNone(finding.evidence.ast_evidence["enclosing_function"])

    def test_function_default_argument_call_uses_enclosing_scope_context(self):
        finding = analyze("def f(value=eval('default expression')):\n    return value\n")[0]
        self.assertIsNone(finding.evidence.ast_evidence["enclosing_function"])

    def test_function_return_annotation_call_uses_enclosing_scope_context(self):
        finding = analyze("def f() -> eval('return annotation'):\n    return None\n")[0]
        self.assertIsNone(finding.evidence.ast_evidence["enclosing_function"])

    def test_class_base_call_uses_enclosing_scope_context(self):
        finding = analyze("class C(eval('class base')):\n    pass\n")[0]
        self.assertIsNone(finding.evidence.ast_evidence["enclosing_class"])

    def test_all_candidates_are_abstain_and_unassessed(self):
        findings = analyze("eval(x)\nos.system(x)\n")
        self.assertTrue(findings)
        for finding in findings:
            self.assertIs(finding.decision, Decision.ABSTAIN)
            self.assertIs(finding.evidence_grade, EvidenceGrade.UNASSESSED)
            self.assertIn("validation is pending", finding.decision_reason)

    def test_empty_and_clean_source_return_no_findings(self):
        self.assertEqual(analyze(""), ())
        self.assertEqual(analyze("def add(left, right):\n    return left + right\n"), ())

    def test_syntax_errors_and_python2_print_are_explicit_errors(self):
        for source in ("def broken(:\n    pass\n", "print 'python 2 syntax'\n"):
            with self.subTest(source=source), self.assertRaisesRegex(ASTDetectorError, "Could not parse supported Python syntax"):
                analyze(source)

    def test_repeated_results_are_deterministic(self):
        source = "import subprocess\nsubprocess.Popen(command, shell=True)\n"
        first = [finding.finding_id for finding in analyze(source)]
        second = [finding.finding_id for finding in analyze(source)]
        self.assertEqual(first, second)

    def test_nonfinite_float_keyword_is_serialized_as_source_and_scan_completes(self):
        source = "import subprocess\nsubprocess.run(cmd, shell=True, timeout=1e999)\n"
        findings = analyze(source)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, "Subprocess call with shell=True")
        self.assertEqual(findings[0].evidence.ast_evidence["keyword_arguments"]["timeout"], "1e999")

    def test_ast_detector_is_enabled_only_by_explicit_orchestrator_option(self):
        logger = logging.getLogger("test-ast-option")
        logger.handlers.clear()
        source = SourceUnit("eval(value)\n", "synthetic.py", "commit")
        orchestrator = AnalysisOrchestrator(logger=logger)
        disabled = orchestrator.analyze(source, AnalysisOptions(run_custom_analyzer=False, run_bandit=False))
        enabled = orchestrator.analyze(
            source, AnalysisOptions(run_custom_analyzer=False, run_bandit=False, run_ast_context=True)
        )
        self.assertEqual(disabled.findings, ())
        self.assertEqual(len(enabled.findings), 1)
        self.assertEqual(list(enabled.metadata["detectors_succeeded"]), ["ast_context"])

    def test_orchestrator_records_ast_syntax_failure(self):
        logger = logging.getLogger("test-ast-error")
        logger.handlers.clear()
        logger.addHandler(logging.NullHandler())
        source = SourceUnit("print 'python 2 syntax'\n", "synthetic.py", "commit")
        report = AnalysisOrchestrator(logger=logger).analyze(
            source, AnalysisOptions(run_custom_analyzer=False, run_bandit=False, run_ast_context=True)
        )
        self.assertEqual(report.findings, ())
        self.assertEqual(report.metadata["detector_failures"][0]["detector_id"], "ast_context")
        self.assertEqual(report.metadata["detector_failures"][0]["error_type"], "ASTDetectorError")


if __name__ == "__main__":
    unittest.main()
