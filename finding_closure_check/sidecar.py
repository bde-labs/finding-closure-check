"""Read the optional coverage manifest and source-witness files.

Both are small JSON files with a closed set of keys. Anything else stops
the run (InputError), so a typo can never widen what counts as covered.
"""
import json
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from .sarif import InputError, load_json

VIEWS = ("raw", "diff")
COVERAGE_KEYS = ("selected_files", "enabled_rules", "execution_successful", "view")
WITNESS_KEYS = ("tool", "ruleId", "artifact", "line", "revision", "fixed")

WitnessKey = Tuple[str, str, Optional[str], Optional[int]]


@dataclass(frozen=True)
class Coverage:
    """What a coverage manifest says about one tool's after run."""

    selected_files: Optional[FrozenSet[str]] = None
    enabled_rules: Optional[FrozenSet[str]] = None
    execution_successful: Optional[bool] = None
    view: str = "raw"


def _fail(label: str, path: str, what: str) -> InputError:
    return InputError(label + ": " + path + ": " + what)


def _closed_object(value: Any, label: str, path: str, keys: Tuple[str, ...]) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise _fail(label, path or "/", "must be an object")
    for key in value:
        if key not in keys:
            raise _fail(label, path + "/" + key, "unknown key (allowed: " + ", ".join(keys) + ")")
    return value


def _check_version(root: Dict[str, Any], label: str) -> None:
    version = root.get("version")
    if type(version) is not int or version != 1:
        raise _fail(label, "/version", "must be 1")


def _string_set(value: Any, label: str, path: str) -> FrozenSet[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _fail(label, path, "must be an array of strings")
    return frozenset(value)


def read_coverage(data: bytes, label: str) -> Dict[str, Coverage]:
    """Parse {"version": 1, "runs": {"<tool>": {...}}}."""
    root = _closed_object(load_json(data, label), label, "", ("version", "runs"))
    _check_version(root, label)
    runs = root.get("runs")
    if not isinstance(runs, dict):
        raise _fail(label, "/runs", "must be an object keyed by tool name")
    result: Dict[str, Coverage] = {}
    for tool, value in runs.items():
        path = "/runs/" + tool
        entry = _closed_object(value, label, path, COVERAGE_KEYS)
        files = None
        if "selected_files" in entry:
            files = _string_set(entry["selected_files"], label, path + "/selected_files")
        rules = None
        if "enabled_rules" in entry:
            rules = _string_set(entry["enabled_rules"], label, path + "/enabled_rules")
        success = entry.get("execution_successful")
        if "execution_successful" in entry and not isinstance(success, bool):
            raise _fail(label, path + "/execution_successful", "must be true or false")
        view = entry.get("view", "raw")
        if view not in VIEWS:
            raise _fail(label, path + "/view", 'must be "raw" or "diff"')
        result[tool] = Coverage(files, rules, success, view)
    return result


def read_witnesses(data: bytes, label: str) -> Dict[WitnessKey, str]:
    """Parse {"version": 1, "witnesses": [...]} into key -> revision."""
    root = _closed_object(load_json(data, label), label, "", ("version", "witnesses"))
    _check_version(root, label)
    items = root.get("witnesses")
    if not isinstance(items, list):
        raise _fail(label, "/witnesses", "must be an array")
    result: Dict[WitnessKey, str] = {}
    for i, value in enumerate(items):
        path = "/witnesses/" + str(i)
        entry = _closed_object(value, label, path, WITNESS_KEYS)
        for key in ("tool", "ruleId", "revision"):
            if not isinstance(entry.get(key), str) or not entry[key]:
                raise _fail(label, path + "/" + key, "must be a non-empty string")
        artifact = entry.get("artifact")
        if artifact is not None and not isinstance(artifact, str):
            raise _fail(label, path + "/artifact", "must be a string or null")
        line = entry.get("line")
        if line is not None and (type(line) is not int or line < 1):
            raise _fail(label, path + "/line", "must be an integer >= 1 or null")
        if entry.get("fixed") is not True:
            raise _fail(label, path + "/fixed", "must be true")
        key: WitnessKey = (entry["tool"], entry["ruleId"], artifact, line)
        if key in result:
            raise _fail(label, path, "repeats an earlier witness for " + json.dumps(list(key)))
        result[key] = entry["revision"]
    return result


def check_coverage_tools(coverage: Dict[str, Coverage], tools: List[str], label: str) -> None:
    """Every tool the manifest names must have a run in the after log."""
    for tool in sorted(coverage):
        if tool not in tools:
            raise _fail(label, "/runs/" + tool, "names a tool with no run in the after log")
