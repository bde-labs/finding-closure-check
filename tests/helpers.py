"""Shared helpers for the tests: in-memory SARIF logs and CLI runs."""
import io
import json
from typing import Any, Dict, List, Optional, Tuple

from finding_closure_check.cli import main

TOOL = "demo-lint"
DIRECTORY = object()


def result(rule: str = "R1", uri: Optional[str] = "a.py", line: Optional[int] = 1,
           msg: Optional[str] = "m", **extra: Any) -> Dict[str, Any]:
    """One SARIF result."""
    item: Dict[str, Any] = {"ruleId": rule}
    if msg is not None:
        item["message"] = {"text": msg}
    if uri is not None or line is not None:
        physical: Dict[str, Any] = {}
        if uri is not None:
            physical["artifactLocation"] = {"uri": uri}
        if line is not None:
            physical["region"] = {"startLine": line}
        item["locations"] = [{"physicalLocation": physical}]
    item.update(extra)
    return item


def run_obj(results: Optional[List[Dict[str, Any]]], tool: str = TOOL,
            files: Tuple[str, ...] = ("a.py", "b.py"), rules: Tuple[str, ...] = ("R1", "R2"),
            invocation: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """One SARIF run; invocation None means a successful one."""
    run: Dict[str, Any] = {
        "tool": {"driver": {"name": tool, "rules": [{"id": r} for r in rules]}},
        "invocations": [invocation if invocation is not None else {"executionSuccessful": True}],
        "artifacts": [{"location": {"uri": f}} for f in files],
    }
    if results is not None:
        run["results"] = results
    return run


def log(*runs: Dict[str, Any]) -> Dict[str, Any]:
    return {"version": "2.1.0", "runs": list(runs)}


def enc(value: Any) -> bytes:
    return json.dumps(value).encode("utf-8")


def cli(argv: List[str], files: Dict[str, Any]) -> Tuple[int, str, str]:
    """Run main() with in-memory files: bytes, a JSON value, or DIRECTORY."""

    def reader(path: str) -> bytes:
        if path not in files:
            raise FileNotFoundError(2, "No such file or directory")
        value = files[path]
        if value is DIRECTORY:
            raise IsADirectoryError(21, "Is a directory")
        if isinstance(value, OSError):
            raise value
        return value if isinstance(value, bytes) else enc(value)

    out, err = io.StringIO(), io.StringIO()
    code = main(argv, out, err, reader)
    return code, out.getvalue(), err.getvalue()


def compare(before: List[Dict[str, Any]], after: Any, *options: str,
            extra: Optional[Dict[str, Any]] = None) -> Tuple[int, str, str]:
    """Compare one before run (these results) with an after log or run."""
    files: Dict[str, Any] = {"before.sarif": log(run_obj(before))}
    files["after.sarif"] = after if "version" in after else log(after)
    files.update(extra or {})
    return cli(list(options) + ["before.sarif", "after.sarif"], files)


def verdicts(out: str) -> List[str]:
    return [line.split(":", 1)[0] for line in out.splitlines() if not line.startswith("result:")]


def reasons(out: str) -> List[str]:
    return [line.split(" - ", 1)[1] for line in out.splitlines() if not line.startswith("result:")]
