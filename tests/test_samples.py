"""Offline tests that run the committed samples. They write no file."""
import io
import os
import unittest
from typing import Tuple

from finding_closure_check.cli import main, read_file
from tests.helpers import verdicts

SAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")


class SampleTests(unittest.TestCase):
    def sample(self, *names: str) -> Tuple[int, str, str]:
        argv = [n if n.startswith("--") else os.path.join(SAMPLES, n) for n in names]
        out, err = io.StringIO(), io.StringIO()
        return main(argv, out, err, read_file), out.getvalue(), err.getvalue()

    def test_samples(self) -> None:
        expect = {
            ("after-clean.sarif",): (0, ["absent_covered_needs_source_check"] * 3),
            ("after-file-excluded.sarif",): (1, ["absent_covered_needs_source_check", "not_covered", "absent_covered_needs_source_check"]),
            ("after-rule-disabled.sarif",): (1, ["not_covered", "absent_covered_needs_source_check", "not_covered"]),
            ("after-failed-run.sarif",): (1, ["incomplete_run"] * 3),
            ("after-suppressed.sarif",): (1, ["absent_covered_needs_source_check", "suppressed", "absent_covered_needs_source_check"]),
            ("after-raw.sarif",): (1, ["still_open", "ambiguous_identity", "relocated"]),
            ("--coverage", "diff-view-coverage.json", "after-clean.sarif"): (1, ["not_covered"] * 3),
            ("--strict-source-witness", "after-clean.sarif"): (1, ["absent_covered_needs_source_check"] * 3),
            ("--strict-source-witness", "--witness", "witness.json", "after-clean.sarif"): (0, ["absent_covered_needs_source_check"] * 3),
        }
        for args, (code, names) in expect.items():
            got_code, out, err = self.sample(*args[:-1], "before.sarif", args[-1])
            self.assertEqual((got_code, verdicts(out), err), (code, names, ""), args)

    def test_sample_text_output(self) -> None:
        code, out, _ = self.sample("before.sarif", "after-raw.sarif")
        self.assertEqual(code, 1)
        self.assertEqual(out, (
            'still_open: tool="demo-lint" ruleId="R1" artifact="src/app.py" line=12 matchKey="partialFingerprints.primaryLocationLineHash=a1b2c3d4:1" executionSuccessful="true" suppression="not_available" nowArtifact="src/app.py" nowLine=12 witness=null - same fingerprint at the same place\n'
            'ambiguous_identity: tool="demo-lint" ruleId="R2" artifact="src/db.py" line=40 matchKey="message:src/db.py" executionSuccessful="true" suppression=null nowArtifact=null nowLine=null witness=null - 2 after results match by message\n'
            'relocated: tool="demo-lint" ruleId="R1" artifact="src/util.py" line=7 matchKey="partialFingerprints.primaryLocationLineHash=e5f6a7b8:1" executionSuccessful="true" suppression="not_available" nowArtifact="src/util.py" nowLine=9 witness=null - same fingerprint at another place\n'
            "result: 3 open finding(s), 0 may close after a source check, 3 refused (still_open=1, relocated=1, suppressed=0, not_covered=0, incomplete_run=0, ambiguous_identity=1, absent_covered_needs_source_check=0)\n"
        ))



if __name__ == "__main__":
    unittest.main()
