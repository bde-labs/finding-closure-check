"""Offline tests for input errors, the forms of SARIF this tool reads, and witnesses."""
import copy
import unittest
from typing import Any, Dict, List

from finding_closure_check.cli import USAGE
from finding_closure_check.sarif import MAX_JSON_DEPTH
from tests.helpers import DIRECTORY, TOOL, cli, compare, enc, log, reasons, result, run_obj, verdicts


class InputErrorTests(unittest.TestCase):
    def assert_exit_2(self, argv: List[str], files: Dict[str, Any], message: str) -> None:
        code, out, err = cli(argv, files)
        self.assertEqual(code, 2, err)
        self.assertEqual(out, "")
        self.assertEqual(err, "finding-closure-check: error: " + message + "\n" + USAGE + "\n")

    def test_usage_errors_exit_2(self) -> None:
        good = {"b": log(run_obj([])), "a": log(run_obj([]))}
        two = "give exactly two files, BEFORE.sarif and AFTER.sarif"
        self.assert_exit_2([], good, two)
        self.assert_exit_2(["b"], good, two)
        self.assert_exit_2(["b", "a", "a"], good, two)
        self.assert_exit_2(["--fast", "b", "a"], good, "unknown option --fast")
        self.assert_exit_2(["-x", "b", "a"], good, "unknown option -x")
        self.assert_exit_2(["--json", "--json", "b", "a"], good, "--json given twice")
        self.assert_exit_2(["b", "a", "--coverage"], good, "--coverage needs a file")
        self.assert_exit_2(["--witness", "w", "--witness", "w", "b", "a"], good, "--witness given twice")
        self.assert_exit_2(["--coverage=c", "b", "a"], good, "unknown option --coverage=c")

    def test_file_errors_exit_2(self) -> None:
        good = log(run_obj([]))
        self.assert_exit_2(["b", "a"], {"a": good}, "b: no such file")
        self.assert_exit_2(["b", "a"], {"b": good, "a": DIRECTORY}, "a: is a directory")
        denied = PermissionError(13, "Permission denied")
        self.assert_exit_2(["b", "a"], {"b": good, "a": denied}, "a: cannot read (Permission denied)")
        self.assert_exit_2(["--coverage", "c", "b", "a"], {"b": good, "a": good}, "c: no such file")
        self.assert_exit_2(["--witness", "w", "b", "a"], {"b": good, "a": good}, "w: no such file")

    def test_json_errors_exit_2(self) -> None:
        good = log(run_obj([]))
        cases = [
            (b"\xff\xfe", "b: not UTF-8"),
            (b'{"version": "2.1.0", "runs": [}', "b: not valid JSON"),
            (b'{"version": "2.1.0", "runs": [], "runs": []}', 'b: duplicate key "runs"'),
            (b'{"version": "2.1.0", "runs": [], "x": NaN}', "b: not valid JSON"),
            (b"[" * 100000 + b"]" * 100000, "b: not valid JSON"),
            (b"[" * (MAX_JSON_DEPTH + 1) + b"]" * (MAX_JSON_DEPTH + 1), "b: not valid JSON"),
            (b'{"a":' * (MAX_JSON_DEPTH + 1) + b"1" + b"}" * (MAX_JSON_DEPTH + 1), "b: not valid JSON"),
            (b"[" * MAX_JSON_DEPTH + b"]" * MAX_JSON_DEPTH, "b: /: must be an object"),
            (b"", "b: not valid JSON"),
            (b"[]", "b: /: must be an object"),
        ]
        for data, message in cases:
            self.assert_exit_2(["b", "a"], {"b": data, "a": good}, message)

    def test_brackets_inside_strings_do_not_trigger_depth_limit(self) -> None:
        good = log(run_obj([]))
        nested_in_string = log(run_obj([]))
        nested_in_string["note"] = '\\"' + "[" * (MAX_JSON_DEPTH + 50) + "\\\\" + "]" * (MAX_JSON_DEPTH + 50)
        code, out, err = cli(["b", "a"], {"b": nested_in_string, "a": good})
        self.assertEqual((code, err), (0, ""))
        self.assertIn("result: 0 open finding(s)", out)

    def test_sarif_shape_errors_exit_2(self) -> None:
        def bad(mutate: Any, message: str) -> None:
            doc = log(run_obj([result()]))
            mutate(doc)
            self.assert_exit_2(["b", "a"], {"b": doc, "a": log(run_obj([]))}, "b: " + message)

        r0 = lambda d: d["runs"][0]["results"][0]  # noqa: E731
        bad(lambda d: d.update(version="2.0.0"), '/version: must be "2.1.0"')
        bad(lambda d: d.pop("runs"), "/runs: must be an array")
        bad(lambda d: d["runs"][0]["tool"]["driver"].update(name=""), "/runs/0/tool/driver/name: must be a non-empty string")
        bad(lambda d: d["runs"][0].update(results={}), "/runs/0/results: must be an array")
        bad(lambda d: r0(d).pop("ruleId"), "/runs/0/results/0: has no ruleId (or rule.id)")
        bad(lambda d: r0(d).update(kind="warning"), "/runs/0/results/0/kind: must be one of fail, pass, open, review, informational, notApplicable")
        bad(lambda d: r0(d)["locations"][0]["physicalLocation"]["region"].update(startLine=0), "/runs/0/results/0/locations/0/physicalLocation/region/startLine: must be an integer >= 1")
        bad(lambda d: r0(d)["locations"][0]["physicalLocation"]["region"].update(startLine=True), "/runs/0/results/0/locations/0/physicalLocation/region/startLine: must be an integer >= 1")
        bad(lambda d: r0(d).update(suppressions=[{"kind": "inSource", "status": "approved"}]), "/runs/0/results/0/suppressions/0/status: must be one of accepted, underReview, rejected")
        bad(lambda d: r0(d).update(baselineState="gone"), "/runs/0/results/0/baselineState: must be one of new, unchanged, updated, absent")
        bad(lambda d: r0(d).update(partialFingerprints={"h": 1}), "/runs/0/results/0/partialFingerprints/h: must be a string")
        bad(lambda d: r0(d)["locations"][0]["physicalLocation"].update(artifactLocation={"index": 2}), "/runs/0/results/0/locations/0/physicalLocation/artifactLocation/index: does not name a run artifact with a uri")
        bad(lambda d: d["runs"][0]["invocations"][0].update(ruleConfigurationOverrides=[{"descriptor": {"index": 9}, "configuration": {"enabled": False}}]), "/runs/0/invocations/0/ruleConfigurationOverrides/0/descriptor: must give id, or index into tool.driver.rules")
        bad(lambda d: d["runs"][0]["invocations"][0].update(executionSuccessful="yes"), "/runs/0/invocations/0/executionSuccessful: must be true or false")
        bad(lambda d: d["runs"].append(copy.deepcopy(d["runs"][0])), 'two runs from tool "demo-lint"; give one run per tool')
        bad(lambda d: r0(d).update(rule={"id": "R2"}), "/runs/0/results/0/rule/id: must match ruleId when both are given")
        bad(lambda d: (d["runs"][0]["tool"].update(extensions=[{}]), r0(d).update(rule={"id": "R1", "toolComponent": {"index": 0}})), "/runs/0/results/0/rule/toolComponent: must give name, guid, or index into a named tool extension")
        bad(lambda d: r0(d).update(rule={"id": "R1", "toolComponent": {"index": 0}}), "/runs/0/results/0/rule/toolComponent/index: does not name a run tool extension")

    def test_sidecar_errors_exit_2(self) -> None:
        files = {"b": log(run_obj([result()])), "a": log(run_obj([]))}

        def bad(option: str, doc: Any, message: str) -> None:
            self.assert_exit_2([option, "s", "b", "a"], dict(files, s=doc), "s: " + message)

        bad("--coverage", {"version": 1, "runs": {TOOL: {"files": []}}}, "/runs/demo-lint/files: unknown key (allowed: selected_files, enabled_rules, execution_successful, view)")
        bad("--coverage", {"version": 2, "runs": {}}, "/version: must be 1")
        bad("--coverage", {"version": True, "runs": {}}, "/version: must be 1")
        bad("--coverage", {"version": 1, "runs": []}, "/runs: must be an object keyed by tool name")
        bad("--coverage", {"version": 1, "runs": {TOOL: {"view": "pr"}}}, '/runs/demo-lint/view: must be "raw" or "diff"')
        bad("--coverage", {"version": 1, "runs": {TOOL: {"selected_files": "a.py"}}}, "/runs/demo-lint/selected_files: must be an array of strings")
        bad("--coverage", {"version": 1, "runs": {TOOL: {"execution_successful": 1}}}, "/runs/demo-lint/execution_successful: must be true or false")
        bad("--coverage", {"version": 1, "runs": {TOOL: {"selected_files": None}}}, "/runs/demo-lint/selected_files: must be an array of strings")
        bad("--coverage", {"version": 1, "runs": {TOOL: {"execution_successful": None}}}, "/runs/demo-lint/execution_successful: must be true or false")
        bad("--coverage", {"version": 1, "runs": {TOOL: {"view": None}}}, '/runs/demo-lint/view: must be "raw" or "diff"')
        bad("--coverage", {"version": 1, "runs": {"other": {}}}, "/runs/other: names a tool with no run in the after log")
        entry = {"tool": TOOL, "ruleId": "R1", "artifact": "a.py", "line": 1, "revision": "r2", "fixed": True}
        bad("--witness", {"version": 1, "witnesses": [dict(entry, fixed="yes")]}, "/witnesses/0/fixed: must be true")
        bad("--witness", {"version": 1, "witnesses": [dict(entry, line=0)]}, "/witnesses/0/line: must be an integer >= 1 or null")
        bad("--witness", {"version": 1, "witnesses": [dict(entry, revision="")]}, "/witnesses/0/revision: must be a non-empty string")
        bad("--witness", {"version": 1, "witnesses": [entry, entry]}, '/witnesses/1: repeats an earlier witness for ["demo-lint", "R1", "a.py", 1]')
        bad("--witness", {"version": 1, "witnesses": {}}, "/witnesses: must be an array")


class ReadTests(unittest.TestCase):
    def test_open_findings_only(self) -> None:
        before = [
            result(kind="pass"), result(kind="open"), result(kind="review"),
            result(kind="informational"), result(kind="notApplicable"),
            result(suppressions=[{"kind": "inSource", "status": "accepted"}]),
            result(suppressions=[{"kind": "external"}]),
            result(baselineState="absent"),
            result(line=2, suppressions=[{"kind": "inSource", "status": "underReview"}]),
            result(line=3, suppressions=[{"kind": "inSource", "status": "rejected"}]),
            result(line=4, suppressions=[]),
            result(line=5, kind="fail", baselineState="unchanged"),
        ]
        code, out, _ = compare(before, run_obj([]))
        self.assertEqual(code, 0)
        self.assertEqual([line.split(" line=")[1].split(" ")[0] for line in out.splitlines()[:-1]], ["2", "3", "4", "5"])
        self.assertTrue(out.endswith("result: 4 open finding(s), 4 may close after a source check, 0 refused (still_open=0, relocated=0, suppressed=0, not_covered=0, incomplete_run=0, ambiguous_identity=0, absent_covered_needs_source_check=4)\n"))

    def test_rule_and_artifact_forms(self) -> None:
        indexed = result(uri=None, line=7)
        indexed["locations"][0]["physicalLocation"]["artifactLocation"] = {"index": 1}
        both = result(rule="R2", uri="a.py", line=9)
        both["locations"][0]["physicalLocation"]["artifactLocation"]["index"] = 1
        by_rule = {"rule": {"id": "R2"}, "message": {"text": "m"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 3}}}]}
        code, out, _ = compare([indexed, by_rule, both], run_obj([result(uri="b.py", line=7), result(rule="R2", line=3), result(rule="R2", line=9)]))
        self.assertEqual(code, 1)
        self.assertEqual(verdicts(out), ["still_open", "still_open", "still_open"])
        self.assertIn('ruleId="R2" artifact="a.py" line=9', out)
        self.assertIn('ruleId="R1" artifact="b.py" line=7', out)
        self.assertIn('ruleId="R2" artifact="a.py" line=3', out)

    def test_bom_and_no_location(self) -> None:
        before = log(run_obj([result(uri=None, line=None), {"ruleId": "R2"}]))
        files = {"b": b"\xef\xbb\xbf" + enc(before), "a": log(run_obj([]))}
        code, out, _ = cli(["b", "a"], files)
        self.assertEqual(code, 1)
        self.assertEqual(verdicts(out), ["not_covered", "not_covered"])
        self.assertEqual(set(reasons(out)), {"the finding has no artifact, so file coverage cannot be shown"})
        self.assertIn('artifact=null line=null matchKey="location:-:-"', out)


class WitnessTests(unittest.TestCase):
    def test_strict_source_witness(self) -> None:
        entry = {"tool": TOOL, "ruleId": "R1", "artifact": "a.py", "line": 1, "revision": "r2", "fixed": True}
        other = dict(entry, line=2, revision="r3")
        witness = {"w": {"version": 1, "witnesses": [entry, other]}}
        before = [result(line=1, msg="m1"), result(line=2, msg="m2"), result(line=3, msg="m3")]
        after = run_obj([result(line=2, msg="m2")])
        code, out, _ = compare(before, after, "--strict-source-witness", "--witness", "w", extra=witness)
        self.assertEqual(code, 1)
        self.assertEqual(verdicts(out), ["absent_covered_needs_source_check", "still_open", "absent_covered_needs_source_check"])
        self.assertEqual([line.split("witness=")[1].split(" ")[0] for line in out.splitlines()[:-1]], ['"r2"', "null", "null"])
        self.assertEqual(reasons(out)[2], "complete run, file covered, rule active, no matching result; no source witness")
        code, out, _ = compare([result(line=1)], run_obj([]), "--strict-source-witness", "--witness", "w", extra=witness)
        self.assertEqual(code, 0)
        code, out, _ = compare([result(line=1)], run_obj([]), "--strict-source-witness")
        self.assertEqual(code, 1)
        code, out, _ = compare([result(line=3)], run_obj([]), "--witness", "w", extra=witness)
        self.assertEqual((code, reasons(out)), (0, ["complete run, file covered, rule active, no matching result"]))


if __name__ == "__main__":
    unittest.main()
