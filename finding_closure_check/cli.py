"""Command line: compare a before and an after SARIF log.

Exit 0: every open before finding is absent from a complete, covered run
(and, with --strict-source-witness, has a source witness). Exit 1: closure is
refused for at least one finding. Exit 2: a usage or input problem.
"""
import json
import sys
from typing import Callable, Dict, List, Optional, TextIO

from .classify import VERDICTS, Verdict, classify
from .sarif import InputError, read_log
from .sidecar import Coverage, WitnessKey, check_coverage_tools, read_coverage, read_witnesses

PROG = "finding-closure-check"
USAGE = (
    "usage: python3 -B -m finding_closure_check [--json] [--coverage FILE] "
    "[--witness FILE] [--strict-source-witness] BEFORE.sarif AFTER.sarif"
)
VALUE_OPTIONS = ("--coverage", "--witness")
FLAG_OPTIONS = ("--json", "--strict-source-witness")

Reader = Callable[[str], bytes]


def printable(text: str) -> str:
    """Escape every character outside printable ASCII, so a message is one safe line."""
    return "".join(c if " " <= c <= "~" else c.encode("unicode_escape").decode("ascii") for c in text)


def read_file(path: str) -> bytes:
    """Read a whole file as bytes."""
    with open(path, "rb") as handle:
        return handle.read()


def _parse_args(argv: List[str]) -> Dict[str, object]:
    options: Dict[str, object] = {}
    files: List[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in VALUE_OPTIONS:
            if arg in options:
                raise InputError(arg + " given twice")
            if i + 1 >= len(argv):
                raise InputError(arg + " needs a file")
            options[arg] = argv[i + 1]
            i += 2
            continue
        if arg in FLAG_OPTIONS:
            if arg in options:
                raise InputError(arg + " given twice")
            options[arg] = True
        elif arg.startswith("-") and arg != "-":
            raise InputError("unknown option " + arg)
        else:
            files.append(arg)
        i += 1
    if len(files) != 2:
        raise InputError("give exactly two files, BEFORE.sarif and AFTER.sarif")
    options["files"] = files
    return options


def _read(reader: Reader, path: str) -> bytes:
    try:
        return reader(path)
    except IsADirectoryError:
        raise InputError(path + ": is a directory") from None
    except FileNotFoundError:
        raise InputError(path + ": no such file") from None
    except OSError as err:
        raise InputError(path + ": cannot read (" + (err.strerror or "error") + ")") from None


def _text_line(v: Verdict) -> str:
    fields = [
        ("tool", v.finding.tool),
        ("ruleId", v.finding.rule_id),
        ("artifact", v.finding.artifact),
        ("line", v.finding.line),
        ("matchKey", v.match_key),
        ("executionSuccessful", v.execution_successful),
        ("suppression", v.suppression),
        ("nowArtifact", v.now.artifact if v.now else None),
        ("nowLine", v.now.line if v.now else None),
        ("witness", v.witness),
    ]
    body = " ".join(name + "=" + json.dumps(value) for name, value in fields)
    return v.verdict + ": " + body + " - " + v.reason


def _counts(verdicts: List[Verdict]) -> Dict[str, int]:
    counts = {name: 0 for name in VERDICTS}
    for v in verdicts:
        counts[v.verdict] += 1
    return counts


def _json_record(v: Verdict) -> Dict[str, object]:
    return {
        "verdict": v.verdict,
        "tool": v.finding.tool,
        "ruleId": v.finding.rule_id,
        "artifact": v.finding.artifact,
        "line": v.finding.line,
        "matchKey": v.match_key,
        "executionSuccessful": v.execution_successful,
        "suppression": v.suppression,
        "nowArtifact": v.now.artifact if v.now else None,
        "nowLine": v.now.line if v.now else None,
        "witness": v.witness,
        "refused": v.refused,
        "reason": v.reason,
    }


def run(argv: List[str], stdout: TextIO, reader: Reader) -> int:
    """Run the check; raises InputError for exit-2 problems."""
    options = _parse_args(argv)
    before_path, after_path = options["files"]  # type: ignore[misc]
    before = read_log(_read(reader, before_path), before_path)
    after = read_log(_read(reader, after_path), after_path)
    coverage: Dict[str, Coverage] = {}
    coverage_path: Optional[object] = options.get("--coverage")
    if isinstance(coverage_path, str):
        coverage = read_coverage(_read(reader, coverage_path), coverage_path)
        check_coverage_tools(coverage, [r.tool for r in after], coverage_path)
    witnesses: Dict[WitnessKey, str] = {}
    witness_path: Optional[object] = options.get("--witness")
    if isinstance(witness_path, str):
        witnesses = read_witnesses(_read(reader, witness_path), witness_path)
    strict = options.get("--strict-source-witness") is True
    verdicts = classify(before, after, coverage, witnesses, strict)
    counts = _counts(verdicts)
    refused = sum(1 for v in verdicts if v.refused)
    may_close = len(verdicts) - refused
    if options.get("--json") is True:
        report = {
            "counts": counts,
            "findings": len(verdicts),
            "may_close": may_close,
            "refused": refused,
            "results": [_json_record(v) for v in verdicts],
            "strict_source_witness": strict,
        }
        stdout.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    else:
        for v in verdicts:
            stdout.write(_text_line(v) + "\n")
        stdout.write(
            "result: " + str(len(verdicts)) + " open finding(s), "
            + str(may_close) + " may close after a source check, "
            + str(refused) + " refused ("
            + ", ".join(name + "=" + str(counts[name]) for name in VERDICTS) + ")\n"
        )
    return 1 if refused else 0


def main(
    argv: List[str],
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
    reader: Reader = read_file,
) -> int:
    """Entry point. Returns the exit code."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    if argv in (["-h"], ["--help"]):
        out.write(USAGE + "\n")
        return 0
    try:
        return run(argv, out, reader)
    except InputError as problem:
        err.write(PROG + ": error: " + printable(str(problem)) + "\n" + USAGE + "\n")
        return 2
