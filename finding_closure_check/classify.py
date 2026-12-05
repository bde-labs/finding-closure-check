"""The conservative closure rule: one verdict for each open before finding.

A finding is never called fixed. The best an absence can earn is
absent_covered_needs_source_check: the after run was complete, covered the
file, had the rule active and shows no matching result.
"""
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .sarif import Finding, Run
from .sidecar import Coverage, WitnessKey

VERDICTS = (
    "still_open",
    "relocated",
    "suppressed",
    "not_covered",
    "incomplete_run",
    "ambiguous_identity",
    "absent_covered_needs_source_check",
)
CLOSABLE = "absent_covered_needs_source_check"


@dataclass(frozen=True)
class Verdict:
    """The verdict for one before finding, with the evidence behind it."""

    finding: Finding
    verdict: str
    reason: str
    match_key: str
    execution_successful: str
    suppression: Optional[str]
    now: Optional[Finding]
    witness: Optional[str]
    refused: bool


def _place(artifact: Optional[str], line: Optional[int]) -> str:
    return (artifact if artifact is not None else "-") + ":" + (str(line) if line is not None else "-")


def _pair_key(pair: Tuple[str, str, str]) -> str:
    return pair[0] + "." + pair[1] + "=" + pair[2]


def _default_key(finding: Finding) -> str:
    if finding.fingerprints:
        return _pair_key(finding.fingerprints[0])
    return "location:" + _place(finding.artifact, finding.line)


def _candidates(before: Finding, after: Run) -> Tuple[str, List[Finding], str]:
    """Return (match kind, candidates, match key), best evidence first."""
    same_rule = [
        f for f in after.findings
        if f.rule_id == before.rule_id and f.kind == "fail" and f.baseline_state != "absent"
    ]
    by_print: List[Tuple[Tuple[str, str, str], Finding]] = []
    by_place: List[Finding] = []
    by_message: List[Finding] = []
    for f in same_rule:
        shared = sorted(set(before.fingerprints) & set(f.fingerprints))
        if shared:
            by_print.append((shared[0], f))
        if f.artifact == before.artifact and f.line == before.line:
            by_place.append(f)
        elif f.artifact == before.artifact and f.message is not None and f.message == before.message:
            by_message.append(f)
    if by_print:
        key = by_print[0][0] if len(by_print) == 1 else min(pair for pair, _ in by_print)
        return "fingerprint", [f for _, f in by_print], _pair_key(key)
    if by_place:
        return "location", by_place, "location:" + _place(before.artifact, before.line)
    if by_message:
        return "message", by_message, "message:" + str(before.artifact)
    return "none", [], _default_key(before)


def _execution_text(run: Run, coverage: Coverage) -> str:
    if coverage.execution_successful is None:
        return run.execution
    return run.execution + "/manifest:" + ("true" if coverage.execution_successful else "false")


def _incomplete_reason(run: Run, coverage: Coverage) -> Optional[str]:
    if run.execution == "false":
        return "an after invocation has executionSuccessful false"
    if coverage.execution_successful is False:
        return "the coverage manifest says execution_successful false"
    if not run.results_present:
        return "the after run has no results array (results is null)"
    if run.execution in ("missing", "no_invocation") and coverage.execution_successful is not True:
        if run.execution == "missing":
            return "an after invocation has no executionSuccessful"
        return "the after run has no invocation and the coverage manifest does not confirm success"
    if run.error_notifications:
        return "the after run has " + str(run.error_notifications) + " error notification(s)"
    return None


def _not_covered_reason(finding: Finding, run: Run, coverage: Coverage) -> Optional[str]:
    if coverage.view == "diff":
        return "the coverage manifest marks the after log as a diff-filtered view"
    if finding.artifact is None:
        return "the finding has no artifact, so file coverage cannot be shown"
    if coverage.selected_files is not None:
        if finding.artifact not in coverage.selected_files:
            return "the artifact is not in the coverage manifest selected_files"
    elif finding.artifact not in run.artifacts:
        return "the artifact is not listed in the after run artifacts"
    if run.rules.get(finding.rule_id) is False:
        return "the rule is disabled in the after run configuration"
    if coverage.enabled_rules is not None:
        if finding.rule_id not in coverage.enabled_rules:
            return "the rule is not in the coverage manifest enabled_rules"
    elif finding.rule_id not in run.rules:
        return "the rule is not listed in the after run tool rules"
    return None


def classify_one(
    finding: Finding,
    after: Optional[Run],
    coverage: Coverage,
    witnesses: Dict[WitnessKey, str],
    strict: bool,
) -> Verdict:
    """Apply the closure rule to one open before finding."""
    if after is None:
        return Verdict(finding, "not_covered", "the after log has no run from this tool",
                       _default_key(finding), "no_run", None, None, None, True)
    execution = _execution_text(after, coverage)
    kind, found, key = _candidates(finding, after)
    if len(found) > 1:
        reason = str(len(found)) + " after results match by " + kind
        return Verdict(finding, "ambiguous_identity", reason, key, execution, None, None, None, True)
    if found:
        match = found[0]
        if match.suppression == "accepted":
            reason = "the matching after result is suppressed (status accepted or absent)"
            return Verdict(finding, "suppressed", reason, key, execution, match.suppression, match, None, True)
        if match.artifact == finding.artifact and match.line == finding.line:
            reason = "same " + kind + " at the same place"
            return Verdict(finding, "still_open", reason, key, execution, match.suppression, match, None, True)
        reason = "same " + kind + " at another place"
        return Verdict(finding, "relocated", reason, key, execution, match.suppression, match, None, True)
    incomplete = _incomplete_reason(after, coverage)
    if incomplete is not None:
        return Verdict(finding, "incomplete_run", incomplete, key, execution, None, None, None, True)
    uncovered = _not_covered_reason(finding, after, coverage)
    if uncovered is not None:
        return Verdict(finding, "not_covered", uncovered, key, execution, None, None, None, True)
    witness = witnesses.get((finding.tool, finding.rule_id, finding.artifact, finding.line))
    reason = "complete run, file covered, rule active, no matching result"
    refused = False
    if witness is None and strict:
        reason += "; no source witness"
        refused = True
    return Verdict(finding, CLOSABLE, reason, key, execution, None, None, witness, refused)


def classify(
    before: List[Run],
    after: List[Run],
    coverage: Dict[str, Coverage],
    witnesses: Dict[WitnessKey, str],
    strict: bool,
) -> List[Verdict]:
    """Classify every open before finding, in before-log order."""
    after_by_tool = {run.tool: run for run in after}
    verdicts = []
    for run in before:
        for finding in run.findings:
            if finding.is_open():
                verdicts.append(classify_one(
                    finding, after_by_tool.get(run.tool),
                    coverage.get(run.tool, Coverage()), witnesses, strict,
                ))
    return verdicts
