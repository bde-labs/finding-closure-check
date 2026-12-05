"""Offline tests for matching, scope rules and output. They write no file."""
import json
import unittest
from typing import Any, Dict, List, Optional

from finding_closure_check.cli import USAGE
from tests.helpers import TOOL, cli, compare, log, reasons, result, run_obj, verdicts


class MatchTests(unittest.TestCase):
    def test_fingerprint_still_open_and_relocated(self) -> None:
        fp = {"partialFingerprints": {"primaryLocationLineHash": "h1"}}
        fp2 = {"fingerprints": {"id/v1": "x"}, "partialFingerprints": {"primaryLocationLineHash": "h2"}}
        before = [result(line=1, **fp), result(line=5, **fp2)]
        after = run_obj([result(line=1, msg="other", **fp), result(uri="b.py", line=9, **fp2)])
        code, out, _ = compare(before, after)
        self.assertEqual(code, 1)
        self.assertEqual(verdicts(out), ["still_open", "relocated"])
        self.assertIn('matchKey="partialFingerprints.primaryLocationLineHash=h1"', out)
        self.assertIn('matchKey="fingerprints.id/v1=x"', out)
        self.assertIn('nowArtifact="b.py" nowLine=9', out)
        self.assertEqual(reasons(out), ["same fingerprint at the same place", "same fingerprint at another place"])

    def test_changed_fingerprint_falls_back_to_place(self) -> None:
        before = [result(partialFingerprints={"primaryLocationLineHash": "h1"})]
        after = run_obj([result(msg="edited", partialFingerprints={"primaryLocationLineHash": "h9"})])
        code, out, _ = compare(before, after)
        self.assertEqual((code, verdicts(out)), (1, ["still_open"]))
        self.assertEqual(reasons(out), ["same location at the same place"])
        self.assertIn('matchKey="location:a.py:1"', out)
        after = run_obj([result(line=5, msg="other", partialFingerprints={"primaryLocationLineHash": "h9"})])
        code, out, _ = compare(before, after)
        self.assertEqual((code, verdicts(out)), (0, ["absent_covered_needs_source_check"]))
        self.assertIn('matchKey="partialFingerprints.primaryLocationLineHash=h1"', out)
        both = result(fingerprints={"id/v1": "z"}, partialFingerprints={"a": "1"})
        code, out, _ = compare([both], run_obj([]))
        self.assertIn('matchKey="fingerprints.id/v1=z"', out)

    def test_location_and_message_fallback(self) -> None:
        before = [result(line=4, msg="same"), result(uri="b.py", line=2, msg="moved"), result(uri="b.py", line=8, msg="gone")]
        after = run_obj([
            result(line=4, msg="new text", partialFingerprints={"h": "only-after"}),
            result(uri="b.py", line=30, msg="moved"),
            result(uri="a.py", line=8, msg="gone"),
        ])
        code, out, _ = compare(before, after)
        self.assertEqual(code, 1)
        self.assertEqual(verdicts(out), ["still_open", "relocated", "absent_covered_needs_source_check"])
        self.assertEqual(reasons(out)[:2], ["same location at the same place", "same message at another place"])
        self.assertIn('matchKey="location:a.py:4"', out)
        self.assertIn('matchKey="message:b.py"', out)

    def test_ambiguous_identity(self) -> None:
        fp = {"partialFingerprints": {"h": "x"}}
        before = [result(line=1, **fp), result(uri="b.py", line=1), result(uri="b.py", line=5, msg="dup")]
        after = run_obj([
            result(line=3, **fp), result(line=6, **fp),
            result(uri="b.py", line=1, msg="p"), result(uri="b.py", line=1, msg="q"),
            result(uri="b.py", line=7, msg="dup"), result(uri="b.py", line=9, msg="dup"),
        ])
        code, out, _ = compare(before, after)
        self.assertEqual(code, 1)
        self.assertEqual(verdicts(out), ["ambiguous_identity"] * 3)
        self.assertEqual(reasons(out), ["2 after results match by fingerprint", "2 after results match by location", "2 after results match by message"])

    def test_suppression_states(self) -> None:
        states = [[{"kind": "inSource", "status": "accepted"}], [{"kind": "external"}],
                  [{"kind": "inSource", "status": "underReview"}], [{"kind": "inSource", "status": "rejected"}],
                  [], None, [{"kind": "inSource", "status": "rejected"}, {"kind": "external", "status": "accepted"}],
                  [{"kind": "inSource", "status": "underReview"}, {"kind": "external", "status": "accepted"}]]
        before = [result(line=i + 1) for i in range(len(states))]
        after_results = []
        for i, state in enumerate(states):
            item = result(line=i + 1)
            if state is not None:
                item["suppressions"] = state
            after_results.append(item)
        code, out, _ = compare(before, run_obj(after_results))
        self.assertEqual(code, 1)
        self.assertEqual(verdicts(out), ["suppressed", "suppressed", "still_open", "still_open", "still_open", "still_open", "suppressed", "suppressed"])
        got = [line.split("suppression=")[1].split(" ")[0] for line in out.splitlines()[:-1]]
        self.assertEqual(got, ['"accepted"', '"accepted"', '"underReview"', '"rejected"', '"none"', '"not_available"', '"accepted"', '"accepted"'])

    def test_non_matching_after_results(self) -> None:
        before = [result(line=1), result(line=2), result(line=3)]
        after = run_obj([result(line=1, kind="pass"), result(line=2, baselineState="absent"), result(rule="R2", line=3)])
        code, out, _ = compare(before, after)
        self.assertEqual((code, verdicts(out)), (0, ["absent_covered_needs_source_check"] * 3))


class ScopeTests(unittest.TestCase):
    def test_incomplete_run_reasons(self) -> None:
        cases = [
            ({"executionSuccessful": False}, None, [], "an after invocation has executionSuccessful false", '"false"'),
            ({"executionSuccessful": False}, None, None, "an after invocation has executionSuccessful false", '"false"'),
            ({}, None, [], "an after invocation has no executionSuccessful", '"missing"'),
            ({"executionSuccessful": True}, None, None, "the after run has no results array (results is null)", '"true"'),
            ({"executionSuccessful": True}, False, [], "the coverage manifest says execution_successful false", '"true/manifest:false"'),
            ({"executionSuccessful": True, "toolExecutionNotifications": [{"level": "error", "message": {"text": "x"}}, {"level": "warning"}],
              "toolConfigurationNotifications": [{"level": "error"}]}, None, [], "the after run has 2 error notification(s)", '"true"'),
        ]
        for invocation, manifest, results, reason, shown in cases:
            extra = {}
            options: List[str] = []
            if manifest is not None:
                extra = {"c": {"version": 1, "runs": {TOOL: {"execution_successful": manifest}}}}
                options = ["--coverage", "c"]
            code, out, _ = compare([result()], run_obj(results, invocation=invocation), *options, extra=extra)
            self.assertEqual((code, verdicts(out), reasons(out)), (1, ["incomplete_run"], [reason]), invocation)
            self.assertIn("executionSuccessful=" + shown, out)
        no_inv = run_obj([])
        no_inv["invocations"] = []
        code, out, _ = compare([result()], no_inv)
        self.assertEqual(reasons(out), ["the after run has no invocation and the coverage manifest does not confirm success"])
        self.assertIn('executionSuccessful="no_invocation"', out)
        for invocations in ([], [{}]):
            run = run_obj([])
            run["invocations"] = invocations
            manifest = {"c": {"version": 1, "runs": {TOOL: {"execution_successful": True}}}}
            code, out, _ = compare([result()], run, "--coverage", "c", extra=manifest)
            self.assertEqual((code, verdicts(out)), (0, ["absent_covered_needs_source_check"]))

    def test_not_covered_reasons(self) -> None:
        def reason_for(after: Dict[str, Any], manifest: Optional[Dict[str, Any]] = None, before: Optional[Dict[str, Any]] = None) -> str:
            extra, options = {}, []
            if manifest is not None:
                extra, options = {"c": {"version": 1, "runs": {TOOL: manifest}}}, ["--coverage", "c"]
            code, out, _ = compare([before or result()], after, *options, extra=extra)
            self.assertEqual(code, 1, out)
            self.assertEqual(verdicts(out), ["not_covered"])
            return reasons(out)[0]

        self.assertEqual(reason_for(log(run_obj([], tool="other"))), "the after log has no run from this tool")
        self.assertEqual(reason_for(run_obj([]), {"view": "diff"}), "the coverage manifest marks the after log as a diff-filtered view")
        self.assertEqual(reason_for(run_obj([], files=("b.py",))), "the artifact is not listed in the after run artifacts")
        self.assertEqual(reason_for(run_obj([]), {"selected_files": ["b.py"]}), "the artifact is not in the coverage manifest selected_files")
        self.assertEqual(reason_for(run_obj([], rules=("R2",))), "the rule is not listed in the after run tool rules")
        self.assertEqual(reason_for(run_obj([]), {"enabled_rules": ["R2"]}), "the rule is not in the coverage manifest enabled_rules")
        disabled = run_obj([])
        disabled["tool"]["driver"]["rules"][0]["defaultConfiguration"] = {"enabled": False}
        self.assertEqual(reason_for(disabled), "the rule is disabled in the after run configuration")
        self.assertEqual(reason_for(disabled, {"enabled_rules": ["R1"]}), "the rule is disabled in the after run configuration")
        by_index = run_obj([], invocation={"executionSuccessful": True, "ruleConfigurationOverrides": [{"descriptor": {"index": 1}, "configuration": {"enabled": False}}]})
        self.assertEqual(reason_for(by_index, before=result(rule="R2")), "the rule is disabled in the after run configuration")
        unlisted = run_obj([], rules=("R2",), invocation={"executionSuccessful": True, "ruleConfigurationOverrides": [
            {"descriptor": {"id": "R1"}, "configuration": {"enabled": True}}]})
        self.assertEqual(reason_for(unlisted), "the rule is not listed in the after run tool rules")
        mixed = run_obj([], invocation={"executionSuccessful": True, "ruleConfigurationOverrides": [
            {"descriptor": {"id": "R1"}, "configuration": {"enabled": False}},
            {"descriptor": {"id": "R1"}, "configuration": {"enabled": True}}]})
        self.assertEqual(reason_for(mixed), "the rule is disabled in the after run configuration")

    def test_covered_forms(self) -> None:
        enabled = run_obj([], invocation={"executionSuccessful": True, "ruleConfigurationOverrides": [
            {"descriptor": {"id": "R1"}, "configuration": {"enabled": True}}]})
        enabled["tool"]["driver"]["rules"][0]["defaultConfiguration"] = {"enabled": False}
        extension = run_obj([], rules=())
        extension["tool"]["extensions"] = [{"name": "pack", "rules": [{"id": "R1"}]}]
        ext_finding = result()
        ext_finding["rule"] = {"id": "R1", "toolComponent": {"name": "pack"}}
        manifest_only = run_obj([], files=(), rules=())
        extra = {"c": {"version": 1, "runs": {TOOL: {"selected_files": ["a.py"], "enabled_rules": ["R1"], "view": "raw"}}}}
        for before_finding, after, options in (
            (result(), enabled, []),
            (ext_finding, extension, []),
            (result(), manifest_only, ["--coverage", "c"]),
        ):
            code, out, _ = compare([before_finding], after, *options, extra=extra)
            self.assertEqual((code, verdicts(out)), (0, ["absent_covered_needs_source_check"]), after)

    def test_tool_component_descriptor_is_rejected(self) -> None:
        # toolComponent names an extension rule. An id on that descriptor must
        # not enable or disable the driver rule that shares the id.
        override = {
            "descriptor": {"id": "R1", "toolComponent": {"name": "pack"}},
            "configuration": {"enabled": False},
        }
        after = run_obj([], invocation={
            "executionSuccessful": True,
            "ruleConfigurationOverrides": [override],
        })
        code, out, err = compare([result()], after)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(
            err.splitlines()[0],
            "finding-closure-check: error: after.sarif: "
            "/runs/0/invocations/0/ruleConfigurationOverrides/0/descriptor: "
            "must give id, or index into tool.driver.rules",
        )

    def test_driver_override_does_not_enable_disabled_extension_rule(self) -> None:
        ext_finding = result()
        ext_finding["rule"] = {"id": "R1", "toolComponent": {"name": "pack"}}
        for descriptor in ({"index": 0}, {"id": "R1"}):
            after = run_obj([], invocation={
                "executionSuccessful": True,
                "ruleConfigurationOverrides": [
                    {"descriptor": descriptor, "configuration": {"enabled": True}},
                ],
            })
            after["tool"]["extensions"] = [{
                "name": "pack",
                "rules": [{"id": "R1", "defaultConfiguration": {"enabled": False}}],
            }]
            code, out, err = compare([ext_finding], after)
            self.assertEqual((code, err, verdicts(out)), (1, "", ["not_covered"]), descriptor)
            self.assertEqual(reasons(out), ["the rule is disabled in the after run configuration"])

        # Extension-only disabled rule also stays disabled when a driver id override enables R1.
        ext_only = run_obj([], rules=(), invocation={
            "executionSuccessful": True,
            "ruleConfigurationOverrides": [
                {"descriptor": {"id": "R1"}, "configuration": {"enabled": True}},
            ],
        })
        ext_only["tool"]["extensions"] = [{
            "name": "pack",
            "rules": [{"id": "R1", "defaultConfiguration": {"enabled": False}}],
        }]
        code, out, err = compare([ext_finding], ext_only)
        self.assertEqual((code, err, verdicts(out)), (1, "", ["not_covered"]))
        self.assertEqual(reasons(out), ["the rule is disabled in the after run configuration"])

    def test_extension_rule_component_identity_is_required_for_coverage_and_matching(self) -> None:
        ext_finding = result()
        ext_finding["rule"] = {"id": "R1", "toolComponent": {"name": "pack"}}

        # Removing extension "pack" refuses closure even when driver still defines R1.
        after_driver_only = run_obj([], rules=("R1",))
        code, out, err = compare([ext_finding], after_driver_only)
        self.assertEqual((code, err, verdicts(out)), (1, "", ["not_covered"]))
        self.assertEqual(reasons(out), ["the rule is not listed in the after run tool component"])

        # A flat coverage manifest enabled_rules cannot stand in for a missing extension.
        manifest = {"c": {"version": 1, "runs": {TOOL: {"enabled_rules": ["R1"]}}}}
        code, out, err = compare([ext_finding], after_driver_only, "--coverage", "c", extra=manifest)
        self.assertEqual((code, err, verdicts(out)), (1, "", ["not_covered"]))
        self.assertEqual(reasons(out), ["the rule is not listed in the after run tool component"])

        # Another extension defining R1 does not cover "pack".
        after_other_ext = run_obj([], rules=("R1",))
        after_other_ext["tool"]["extensions"] = [{"name": "other", "rules": [{"id": "R1"}]}]
        code, out, err = compare([ext_finding], after_other_ext)
        self.assertEqual((code, err, verdicts(out)), (1, "", ["not_covered"]))
        self.assertEqual(reasons(out), ["the rule is not listed in the after run tool component"])

        # Present and enabled "pack" with R1 allows closure, even if driver does not list R1.
        after_pack = run_obj([], rules=())
        after_pack["tool"]["extensions"] = [{"name": "pack", "rules": [{"id": "R1"}]}]
        code, out, err = compare([ext_finding], after_pack)
        self.assertEqual((code, err, verdicts(out)), (0, "", ["absent_covered_needs_source_check"]))

        # Extension resolved via toolComponent.index matches by extension identity across runs.
        before_indexed_finding = result()
        before_indexed_finding["rule"] = {"id": "R1", "toolComponent": {"index": 0}}
        before_run = run_obj([before_indexed_finding], rules=("R1",))
        before_run["tool"]["extensions"] = [{"name": "pack", "rules": [{"id": "R1"}]}]
        code, out, err = cli(["b", "a"], {"b": log(before_run), "a": log(after_driver_only)})
        self.assertEqual((code, err, verdicts(out)), (1, "", ["not_covered"]))
        self.assertEqual(reasons(out), ["the rule is not listed in the after run tool component"])
        code, out, err = cli(["b", "a"], {"b": log(before_run), "a": log(after_pack)})
        self.assertEqual((code, err, verdicts(out)), (0, "", ["absent_covered_needs_source_check"]))

        # A driver R1 finding does not match an extension "pack" R1 finding.
        after_driver_hit = run_obj([result()], rules=("R1",))
        code, out, err = compare([ext_finding], after_driver_hit)
        self.assertEqual((code, err, verdicts(out)), (1, "", ["not_covered"]))
        self.assertEqual(reasons(out), ["the rule is not listed in the after run tool component"])

        # An extension "pack" R1 finding in after does match and stays still_open.
        after_pack_hit = run_obj([ext_finding], rules=())
        after_pack_hit["tool"]["extensions"] = [{"name": "pack", "rules": [{"id": "R1"}]}]
        code, out, err = compare([ext_finding], after_pack_hit)
        self.assertEqual((code, err, verdicts(out)), (1, "", ["still_open"]))

    def test_empty_tool_component_refers_to_driver(self) -> None:
        for tc in ({}, {"index": -1}):
            driver_finding = result()
            driver_finding["rule"] = {"id": "R1", "toolComponent": tc}

            # Driver rule active closes even when an extension disables the same ruleId.
            after_driver = run_obj([], rules=("R1",))
            after_driver["tool"]["extensions"] = [{
                "name": "pack",
                "rules": [{"id": "R1", "defaultConfiguration": {"enabled": False}}],
            }]
            code, out, err = compare([driver_finding], after_driver)
            self.assertEqual((code, err, verdicts(out)), (0, "", ["absent_covered_needs_source_check"]), tc)

            # Extension-only R1 does not cover a driver reference.
            after_ext_only = run_obj([], rules=())
            after_ext_only["tool"]["extensions"] = [{"name": "pack", "rules": [{"id": "R1"}]}]
            code, out, err = compare([driver_finding], after_ext_only)
            self.assertEqual((code, err, verdicts(out)), (1, "", ["not_covered"]), tc)
            self.assertEqual(reasons(out), ["the rule is not listed in the after run tool component"])

            # Matches a driver finding in after (with omitted toolComponent), not an extension finding.
            code, out, err = compare([driver_finding], run_obj([result()], rules=("R1",)))
            self.assertEqual((code, err, verdicts(out)), (1, "", ["still_open"]), tc)

            ext_hit = result()
            ext_hit["rule"] = {"id": "R1", "toolComponent": {"name": "pack"}}
            after_ext_hit = run_obj([ext_hit], rules=("R1",))
            after_ext_hit["tool"]["extensions"] = [{"name": "pack", "rules": [{"id": "R1"}]}]
            code, out, err = compare([driver_finding], after_ext_hit)
            self.assertEqual((code, err, verdicts(out)), (0, "", ["absent_covered_needs_source_check"]), tc)

    def test_omitted_tool_component_requires_driver_rule_coverage(self) -> None:
        # Extension-only R1 does not cover a driver finding that omitted rule.toolComponent.
        after_ext_only = run_obj([], rules=())
        after_ext_only["tool"]["extensions"] = [{"name": "pack", "rules": [{"id": "R1"}]}]
        code, out, err = compare([result()], after_ext_only)
        self.assertEqual((code, err, verdicts(out)), (1, "", ["not_covered"]))
        self.assertEqual(reasons(out), ["the rule is not listed in the after run tool rules"])

        # Driver R1 active closes even when an extension disables the same ruleId.
        after_driver = run_obj([], rules=("R1",))
        after_driver["tool"]["extensions"] = [{
            "name": "pack",
            "rules": [{"id": "R1", "defaultConfiguration": {"enabled": False}}],
        }]
        code, out, err = compare([result()], after_driver)
        self.assertEqual((code, err, verdicts(out)), (0, "", ["absent_covered_needs_source_check"]))

    def test_guid_only_component_resolves_in_its_own_run(self) -> None:
        # Driver referenced by GUID in before matches after driver even when after omits guid.
        before_driver_finding = result()
        before_driver_finding["rule"] = {"id": "R1", "toolComponent": {"guid": "DRV-1"}}
        before_run = run_obj([before_driver_finding], rules=("R1",))
        before_run["tool"]["driver"]["guid"] = "DRV-1"
        after_same_hit = run_obj([result()], rules=("R1",))
        code, out, err = cli(["b", "a"], {"b": log(before_run), "a": log(after_same_hit)})
        self.assertEqual((code, err, verdicts(out)), (1, "", ["still_open"]))
        after_closed = run_obj([], rules=("R1",))
        code, out, err = cli(["b", "a"], {"b": log(before_run), "a": log(after_closed)})
        self.assertEqual((code, err, verdicts(out)), (0, "", ["absent_covered_needs_source_check"]))

        # Extension referenced by GUID in before matches after index-only extension without guid.
        before_ext_finding = result()
        before_ext_finding["rule"] = {"id": "R1", "toolComponent": {"guid": "EXT-1"}}
        before_ext_run = run_obj([before_ext_finding], rules=())
        before_ext_run["tool"]["extensions"] = [{"name": "pack", "guid": "EXT-1", "rules": [{"id": "R1"}]}]
        after_ext_finding = result()
        after_ext_finding["rule"] = {"id": "R1", "toolComponent": {"index": 0}}
        after_ext_hit = run_obj([after_ext_finding], rules=())
        after_ext_hit["tool"]["extensions"] = [{"name": "pack", "rules": [{"id": "R1"}]}]
        code, out, err = cli(["b", "a"], {"b": log(before_ext_run), "a": log(after_ext_hit)})
        self.assertEqual((code, err, verdicts(out)), (1, "", ["still_open"]))
        after_ext_closed = run_obj([], rules=())
        after_ext_closed["tool"]["extensions"] = [{"name": "pack", "rules": [{"id": "R1"}]}]
        code, out, err = cli(["b", "a"], {"b": log(before_ext_run), "a": log(after_ext_closed)})
        self.assertEqual((code, err, verdicts(out)), (0, "", ["absent_covered_needs_source_check"]))

    def test_match_wins_over_scope(self) -> None:
        after = run_obj([result()], files=(), rules=(), invocation={"executionSuccessful": False})
        code, out, _ = compare([result()], after)
        self.assertEqual((code, verdicts(out)), (1, ["still_open"]))
        self.assertIn('executionSuccessful="false"', out)


class OutputTests(unittest.TestCase):
    def test_json_output(self) -> None:
        code, out, _ = compare([result(uri="b.py", line=2, msg="x")], run_obj([result(uri="b.py", line=6, msg="x")]), "--json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out), {
            "counts": {"absent_covered_needs_source_check": 0, "ambiguous_identity": 0, "incomplete_run": 0,
                       "not_covered": 0, "relocated": 1, "still_open": 0, "suppressed": 0},
            "findings": 1, "may_close": 0, "refused": 1, "strict_source_witness": False,
            "results": [{"artifact": "b.py", "executionSuccessful": "true", "line": 2, "matchKey": "message:b.py",
                         "nowArtifact": "b.py", "nowLine": 6, "reason": "same message at another place", "refused": True,
                         "ruleId": "R1", "suppression": "not_available", "tool": "demo-lint", "verdict": "relocated",
                         "witness": None}],
        })
        self.assertEqual(out, json.dumps(json.loads(out), sort_keys=True, indent=2) + "\n")

    def test_output_is_ascii_one_line_each(self) -> None:
        odd = "a\nb\ud800\u00e9.py"
        code, out, err = compare([result(uri=odd, line=1)], run_obj([result(uri=odd, line=3)], files=(odd,)))
        self.assertEqual((code, err, verdicts(out)), (1, "", ["relocated"]))
        self.assertTrue(out.isascii())
        self.assertEqual(len(out.splitlines()), 2)
        self.assertIn('artifact="a\\nb\\ud800\\u00e9.py" line=1 matchKey="message:a\\nb\\ud800\\u00e9.py"', out)
        manifest = {"c": {"version": 1, "runs": {"x\ny\ud800": {}}}}
        code, out, err = compare([result()], run_obj([]), "--coverage", "c", extra=manifest)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err.splitlines()[0], "finding-closure-check: error: c: /runs/x\\ny\\ud800: names a tool with no run in the after log")

    def test_help_and_no_findings(self) -> None:
        for flag in ("-h", "--help"):
            self.assertEqual(cli([flag], {}), (0, USAGE + "\n", ""))
        code, out, err = compare([], run_obj([]))
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "result: 0 open finding(s), 0 may close after a source check, 0 refused (still_open=0, relocated=0, suppressed=0, not_covered=0, incomplete_run=0, ambiguous_identity=0, absent_covered_needs_source_check=0)\n")


if __name__ == "__main__":
    unittest.main()
