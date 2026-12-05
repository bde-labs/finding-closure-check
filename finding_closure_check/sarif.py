"""Read a SARIF 2.1.0 log into the few facts the closure rule needs.

Only the properties this tool reads are checked. A property with the wrong
type stops the run (InputError); unknown properties are ignored.
"""
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

KINDS = ("fail", "pass", "open", "review", "informational", "notApplicable")
BASELINE_STATES = ("new", "unchanged", "updated", "absent")
SUPPRESSION_STATUSES = ("accepted", "underReview", "rejected")
MAX_JSON_DEPTH = 128
_JSON_TOKEN_RE = re.compile(r'"(?:\\.|[^"\\])*(?:"|\\?\Z)|[\[\]{}]', re.DOTALL)


class InputError(Exception):
    """An input file or argument cannot be used. The CLI exits 2."""


class _DuplicateKey(Exception):
    pass


class _BadConstant(Exception):
    pass


def _no_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKey(key)
        result[key] = value
    return result


def _no_constant(name: str) -> Any:
    raise _BadConstant(name)


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Reject deeply nested JSON arrays/objects independently of Python's json stack."""
    stack: List[str] = []
    for match in _JSON_TOKEN_RE.finditer(text):
        tok = match.group(0)
        if tok == "[":
            stack.append("]")
            if len(stack) > max_depth:
                raise RecursionError("JSON nesting depth exceeded")
        elif tok == "{":
            stack.append("}")
            if len(stack) > max_depth:
                raise RecursionError("JSON nesting depth exceeded")
        elif tok in ("]", "}"):
            if not stack or stack[-1] != tok:
                return
            stack.pop()


def load_json(data: bytes, label: str) -> Any:
    """Parse strict JSON: UTF-8 (a BOM is allowed), no duplicate keys, no NaN."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError(label + ": not UTF-8") from None
    if text.startswith("\ufeff"):
        text = text[1:]
    try:
        _check_json_depth(text)
        return json.loads(
            text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant
        )
    except _DuplicateKey as err:
        raise InputError(label + ": duplicate key " + json.dumps(err.args[0])) from None
    except (_BadConstant, ValueError, RecursionError):
        raise InputError(label + ": not valid JSON") from None


@dataclass(frozen=True)
class ToolComponent:
    """Identity of a SARIF tool component referenced by result.rule.toolComponent."""

    name: Optional[str]
    guid: Optional[str]
    is_extension: bool = False
    is_driver: bool = False


@dataclass(frozen=True)
class Extension:
    """One tool.extensions[] entry with its identity and rule table."""

    name: Optional[str]
    guid: Optional[str]
    rules: Dict[str, bool]


@dataclass(frozen=True)
class Finding:
    """One SARIF result, reduced to what matching and closure need."""

    tool: str
    rule_id: str
    kind: str
    artifact: Optional[str]
    line: Optional[int]
    message: Optional[str]
    fingerprints: Tuple[Tuple[str, str, str], ...]
    suppression: str
    baseline_state: Optional[str]
    tool_component: Optional[ToolComponent] = None

    def is_open(self) -> bool:
        """A failing result that is not suppressed and not marked absent."""
        return (
            self.kind == "fail"
            and self.suppression != "accepted"
            and self.baseline_state != "absent"
        )


@dataclass(frozen=True)
class Run:
    """One SARIF run: its results and its native scope evidence."""

    tool: str
    results_present: bool
    findings: Tuple[Finding, ...]
    execution: str
    error_notifications: int
    artifacts: FrozenSet[str]
    rules: Dict[str, bool]
    driver_guid: Optional[str] = None
    driver_rules: Optional[Dict[str, bool]] = None
    extensions: Tuple[Extension, ...] = ()


class _Reader:
    def __init__(self, label: str) -> None:
        self.label = label

    def fail(self, path: str, what: str) -> InputError:
        return InputError(self.label + ": " + (path or "/") + ": " + what)

    def obj(self, value: Any, path: str) -> Dict[str, Any]:
        if not isinstance(value, dict):
            raise self.fail(path, "must be an object")
        return value

    def opt_obj(self, parent: Dict[str, Any], key: str, path: str) -> Optional[Dict[str, Any]]:
        value = parent.get(key)
        if value is None:
            return None
        return self.obj(value, path + "/" + key)

    def opt_list(self, parent: Dict[str, Any], key: str, path: str) -> Optional[List[Any]]:
        value = parent.get(key)
        if value is None:
            return None
        if not isinstance(value, list):
            raise self.fail(path + "/" + key, "must be an array")
        return value

    def opt_str(self, parent: Dict[str, Any], key: str, path: str) -> Optional[str]:
        value = parent.get(key)
        if value is None:
            return None
        if not isinstance(value, str):
            raise self.fail(path + "/" + key, "must be a string")
        return value

    def opt_bool(self, parent: Dict[str, Any], key: str, path: str) -> Optional[bool]:
        value = parent.get(key)
        if value is None:
            return None
        if not isinstance(value, bool):
            raise self.fail(path + "/" + key, "must be true or false")
        return value

    def opt_index(self, parent: Dict[str, Any], key: str, path: str, minimum: int) -> Optional[int]:
        value = parent.get(key)
        if value is None:
            return None
        if type(value) is not int or value < minimum:
            raise self.fail(path + "/" + key, "must be an integer >= " + str(minimum))
        return value

    def choice(self, parent: Dict[str, Any], key: str, path: str, allowed: Tuple[str, ...]) -> Optional[str]:
        value = self.opt_str(parent, key, path)
        if value is not None and value not in allowed:
            raise self.fail(path + "/" + key, "must be one of " + ", ".join(allowed))
        return value

    def string_map(self, parent: Dict[str, Any], key: str, path: str) -> Dict[str, str]:
        value = self.opt_obj(parent, key, path)
        if value is None:
            return {}
        for name, item in value.items():
            if not isinstance(item, str):
                raise self.fail(path + "/" + key + "/" + name, "must be a string")
        return value


def _suppression_state(reader: _Reader, result: Dict[str, Any], path: str) -> str:
    items = reader.opt_list(result, "suppressions", path)
    if items is None:
        return "not_available"
    statuses = []
    for i, item in enumerate(items):
        sup = reader.obj(item, path + "/suppressions/" + str(i))
        status = reader.choice(sup, "status", path + "/suppressions/" + str(i), SUPPRESSION_STATUSES)
        statuses.append(status or "accepted")
    if not statuses:
        return "none"
    for state in ("accepted", "underReview"):
        if state in statuses:
            return state
    return "rejected"


def _location(reader: _Reader, result: Dict[str, Any], path: str, artifact_uris: List[Optional[str]]) -> Tuple[Optional[str], Optional[int]]:
    locations = reader.opt_list(result, "locations", path)
    if not locations:
        return None, None
    lpath = path + "/locations/0"
    location = reader.obj(locations[0], lpath)
    physical = reader.opt_obj(location, "physicalLocation", lpath)
    if physical is None:
        return None, None
    ppath = lpath + "/physicalLocation"
    artifact: Optional[str] = None
    art = reader.opt_obj(physical, "artifactLocation", ppath)
    if art is not None:
        apath = ppath + "/artifactLocation"
        artifact = reader.opt_str(art, "uri", apath)
        index = reader.opt_index(art, "index", apath, 0)
        if artifact is None and index is not None:
            if index >= len(artifact_uris) or artifact_uris[index] is None:
                raise reader.fail(apath + "/index", "does not name a run artifact with a uri")
            artifact = artifact_uris[index]
    line: Optional[int] = None
    region = reader.opt_obj(physical, "region", ppath)
    if region is not None:
        line = reader.opt_index(region, "startLine", ppath + "/region", 1)
    return artifact, line


def _read_tool_component(
    reader: _Reader,
    rule: Dict[str, Any],
    path: str,
    tool: str,
    driver_guid: Optional[str],
    extensions: Tuple[Extension, ...],
) -> Optional[ToolComponent]:
    tc = reader.opt_obj(rule, "toolComponent", path)
    if tc is None:
        return None
    tc_path = path + "/toolComponent"
    name = reader.opt_str(tc, "name", tc_path)
    if name == "":
        raise reader.fail(tc_path + "/name", "must be a non-empty string")
    guid = reader.opt_str(tc, "guid", tc_path)
    if guid == "":
        raise reader.fail(tc_path + "/guid", "must be a non-empty string")
    raw_index = tc.get("index")
    is_extension = False
    is_driver = False
    if raw_index is not None:
        if type(raw_index) is not int or raw_index < -1:
            raise reader.fail(tc_path + "/index", "must be an integer >= -1")
        if raw_index >= 0:
            if raw_index >= len(extensions):
                raise reader.fail(tc_path + "/index", "does not name a run tool extension")
            is_extension = True
            ext = extensions[raw_index]
            if name is not None and ext.name is not None and name != ext.name:
                raise reader.fail(tc_path + "/name", "does not match tool.extensions[" + str(raw_index) + "].name")
            if guid is not None and ext.guid is not None and guid != ext.guid:
                raise reader.fail(tc_path + "/guid", "does not match tool.extensions[" + str(raw_index) + "].guid")
            if name is None:
                name = ext.name
            if guid is None:
                guid = ext.guid
            if name is None and guid is None:
                raise reader.fail(tc_path, "must give name, guid, or index into a named tool extension")
    if not is_extension:
        if guid is not None:
            driver_match = driver_guid is not None and guid == driver_guid and (name is None or name == tool)
            ext_matches = [
                ext for ext in extensions
                if ext.guid == guid and (name is None or ext.name is None or name == ext.name)
            ]
            if driver_match and not ext_matches:
                is_driver = True
                if name is None:
                    name = tool
            elif ext_matches and not driver_match:
                is_extension = True
                if name is None:
                    ext_names = {ext.name for ext in ext_matches if ext.name is not None}
                    if len(ext_names) == 1:
                        name = next(iter(ext_names))
        elif name is None:
            is_driver = True
    return ToolComponent(name=name, guid=guid, is_extension=is_extension, is_driver=is_driver)


def _finding(
    reader: _Reader,
    tool: str,
    driver_guid: Optional[str],
    value: Any,
    path: str,
    artifact_uris: List[Optional[str]],
    extensions: Tuple[Extension, ...],
) -> Finding:
    result = reader.obj(value, path)
    rule_id = reader.opt_str(result, "ruleId", path)
    rule = reader.opt_obj(result, "rule", path)
    tool_component: Optional[ToolComponent] = None
    if rule is not None:
        rule_ref_id = reader.opt_str(rule, "id", path + "/rule")
        if rule_id is None:
            rule_id = rule_ref_id
        elif rule_ref_id is not None and rule_ref_id != rule_id:
            raise reader.fail(path + "/rule/id", "must match ruleId when both are given")
        tool_component = _read_tool_component(reader, rule, path + "/rule", tool, driver_guid, extensions)
    if rule_id is None:
        raise reader.fail(path, "has no ruleId (or rule.id)")
    kind = reader.choice(result, "kind", path, KINDS) or "fail"
    artifact, line = _location(reader, result, path, artifact_uris)
    message_obj = reader.opt_obj(result, "message", path)
    message = None
    if message_obj is not None:
        message = reader.opt_str(message_obj, "text", path + "/message")
    pairs = []
    for family in ("fingerprints", "partialFingerprints"):
        for name, item in reader.string_map(result, family, path).items():
            pairs.append((family, name, item))
    return Finding(
        tool=tool,
        rule_id=rule_id,
        kind=kind,
        artifact=artifact,
        line=line,
        message=message,
        fingerprints=tuple(sorted(pairs)),
        suppression=_suppression_state(reader, result, path),
        baseline_state=reader.choice(result, "baselineState", path, BASELINE_STATES),
        tool_component=tool_component,
    )


def _read_rules(reader: _Reader, component: Dict[str, Any], path: str) -> List[Tuple[str, bool]]:
    entries: List[Tuple[str, bool]] = []
    for i, item in enumerate(reader.opt_list(component, "rules", path) or []):
        rpath = path + "/rules/" + str(i)
        rule = reader.obj(item, rpath)
        rule_id = reader.opt_str(rule, "id", rpath)
        if rule_id is None:
            raise reader.fail(rpath, "has no id")
        enabled = True
        config = reader.opt_obj(rule, "defaultConfiguration", rpath)
        if config is not None:
            enabled = reader.opt_bool(config, "enabled", rpath + "/defaultConfiguration") is not False
        entries.append((rule_id, enabled))
    return entries


def _execution(reader: _Reader, invocations: List[Any], path: str) -> str:
    if not invocations:
        return "no_invocation"
    states = []
    for i, item in enumerate(invocations):
        inv = reader.obj(item, path + "/invocations/" + str(i))
        states.append(reader.opt_bool(inv, "executionSuccessful", path + "/invocations/" + str(i)))
    if False in states:
        return "false"
    if None in states:
        return "missing"
    return "true"


def _count_errors(reader: _Reader, inv: Dict[str, Any], path: str) -> int:
    count = 0
    for key in ("toolExecutionNotifications", "toolConfigurationNotifications"):
        for i, item in enumerate(reader.opt_list(inv, key, path) or []):
            note = reader.obj(item, path + "/" + key + "/" + str(i))
            if reader.opt_str(note, "level", path + "/" + key + "/" + str(i)) == "error":
                count += 1
    return count


def _apply_overrides(
    reader: _Reader,
    inv: Dict[str, Any],
    path: str,
    driver_rule_count: int,
    id_overrides: Dict[str, List[bool]],
    index_overrides: Dict[int, List[bool]],
) -> None:
    for i, item in enumerate(reader.opt_list(inv, "ruleConfigurationOverrides", path) or []):
        opath = path + "/ruleConfigurationOverrides/" + str(i)
        override = reader.obj(item, opath)
        descriptor = reader.obj(override.get("descriptor"), opath + "/descriptor")
        # toolComponent names an extension rule. Only driver rules are targeted
        # by id or index here, so reject toolComponent descriptors explicitly.
        if "toolComponent" in descriptor:
            raise reader.fail(opath + "/descriptor", "must give id, or index into tool.driver.rules")
        rule_id = reader.opt_str(descriptor, "id", opath + "/descriptor")
        index: Optional[int] = None
        if rule_id is None:
            index = reader.opt_index(descriptor, "index", opath + "/descriptor", 0)
            if index is None or index >= driver_rule_count:
                raise reader.fail(opath + "/descriptor", "must give id, or index into tool.driver.rules")
        config = reader.obj(override.get("configuration"), opath + "/configuration")
        enabled = reader.opt_bool(config, "enabled", opath + "/configuration")
        if enabled is not None:
            if rule_id is not None:
                id_overrides.setdefault(rule_id, []).append(enabled)
            elif index is not None:
                index_overrides.setdefault(index, []).append(enabled)


def _run(reader: _Reader, value: Any, path: str) -> Run:
    run = reader.obj(value, path)
    tool_obj = reader.obj(run.get("tool"), path + "/tool")
    driver = reader.obj(tool_obj.get("driver"), path + "/tool/driver")
    tool = reader.opt_str(driver, "name", path + "/tool/driver")
    if not tool:
        raise reader.fail(path + "/tool/driver/name", "must be a non-empty string")
    driver_guid = reader.opt_str(driver, "guid", path + "/tool/driver")
    if driver_guid == "":
        raise reader.fail(path + "/tool/driver/guid", "must be a non-empty string")
    driver_entries = _read_rules(reader, driver, path + "/tool/driver")
    extensions_list: List[Extension] = []
    extension_rules: Dict[str, bool] = {}
    for i, ext in enumerate(reader.opt_list(tool_obj, "extensions", path + "/tool") or []):
        epath = path + "/tool/extensions/" + str(i)
        ext_obj = reader.obj(ext, epath)
        ext_name = reader.opt_str(ext_obj, "name", epath)
        if ext_name == "":
            raise reader.fail(epath + "/name", "must be a non-empty string")
        ext_guid = reader.opt_str(ext_obj, "guid", epath)
        if ext_guid == "":
            raise reader.fail(epath + "/guid", "must be a non-empty string")
        comp_rules: Dict[str, bool] = {}
        for rule_id, enabled in _read_rules(reader, ext_obj, epath):
            comp_rules[rule_id] = comp_rules.get(rule_id, True) and enabled
            extension_rules[rule_id] = extension_rules.get(rule_id, True) and enabled
        extensions_list.append(Extension(name=ext_name, guid=ext_guid, rules=comp_rules))
    extensions = tuple(extensions_list)
    artifact_uris: List[Optional[str]] = []
    for i, item in enumerate(reader.opt_list(run, "artifacts", path) or []):
        apath = path + "/artifacts/" + str(i)
        art = reader.obj(item, apath)
        loc = reader.opt_obj(art, "location", apath)
        artifact_uris.append(None if loc is None else reader.opt_str(loc, "uri", apath + "/location"))
    invocations = reader.opt_list(run, "invocations", path) or []
    execution = _execution(reader, invocations, path)
    errors = 0
    id_overrides: Dict[str, List[bool]] = {}
    index_overrides: Dict[int, List[bool]] = {}
    for i, item in enumerate(invocations):
        ipath = path + "/invocations/" + str(i)
        inv = reader.obj(item, ipath)
        errors += _count_errors(reader, inv, ipath)
        _apply_overrides(reader, inv, ipath, len(driver_entries), id_overrides, index_overrides)
    driver_rules: Dict[str, bool] = {}
    for idx, (rule_id, default_enabled) in enumerate(driver_entries):
        states = id_overrides.get(rule_id, []) + index_overrides.get(idx, [])
        if False in states:
            effective = False
        elif states:
            effective = True
        else:
            effective = default_enabled
        driver_rules[rule_id] = driver_rules.get(rule_id, True) and effective
    for rule_id, states in id_overrides.items():
        if False in states:
            driver_rules[rule_id] = False
    rules: Dict[str, bool] = dict(driver_rules)
    for rule_id, enabled in extension_rules.items():
        rules[rule_id] = rules.get(rule_id, True) and enabled
    results = reader.opt_list(run, "results", path)
    findings = tuple(
        _finding(reader, tool, driver_guid, item, path + "/results/" + str(i), artifact_uris, extensions)
        for i, item in enumerate(results or [])
    )
    return Run(
        tool=tool,
        results_present=results is not None,
        findings=findings,
        execution=execution,
        error_notifications=errors,
        artifacts=frozenset(uri for uri in artifact_uris if uri is not None),
        rules=rules,
        driver_guid=driver_guid,
        driver_rules=driver_rules,
        extensions=extensions,
    )


def read_log(data: bytes, label: str) -> List[Run]:
    """Parse one SARIF 2.1.0 log. Raises InputError on any shape problem."""
    reader = _Reader(label)
    root = reader.obj(load_json(data, label), "")
    if root.get("version") != "2.1.0":
        raise reader.fail("/version", 'must be "2.1.0"')
    runs_value = root.get("runs")
    if not isinstance(runs_value, list):
        raise reader.fail("/runs", "must be an array")
    runs = [_run(reader, item, "/runs/" + str(i)) for i, item in enumerate(runs_value)]
    seen = set()
    for run in runs:
        if run.tool in seen:
            raise InputError(label + ": two runs from tool " + json.dumps(run.tool) + "; give one run per tool")
        seen.add(run.tool)
    return runs
