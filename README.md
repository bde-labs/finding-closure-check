# finding-closure-check

[![Checks](https://github.com/bde-labs/finding-closure-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/finding-closure-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

An offline checker that compares a `before` and an `after` SARIF 2.1.0 log and refuses to close a code-review finding just because the later report is quiet.

When a finding disappears from the next report, the quiet report can mean three different things: the code was fixed, the scanner did not look at the file or rule, or the report hid the finding (a suppression or a diff-filtered view). This tool gives every open `before` finding one verdict and names the evidence behind it. It never says a finding is fixed. The best an absence can earn is `absent_covered_needs_source_check`: the `after` run was complete, covered the file, had the rule active and shows no matching result. Someone still has to check the source.

It reads only the files you name, writes nothing, runs no analyzer and never uses the network. Python 3.9 or later, standard library only.

## Run

```
python3 -B -m finding_closure_check [--json] [--coverage FILE] [--witness FILE] [--strict-source-witness] BEFORE.sarif AFTER.sarif
```

Each open `before` finding gives one line, in `before` order:

```
<verdict>: tool=... ruleId=... artifact=... line=... matchKey=... executionSuccessful=... suppression=... nowArtifact=... nowLine=... witness=... - <reason>
```

Every value is JSON with ASCII escapes (`"text"`, a number or `null`), so each finding is exactly one line. Then one `result:` line gives the counts. `--json` prints one JSON object with sorted keys: `counts`, `findings`, `may_close`, `refused`, `strict_source_witness` and `results` (one object per finding with the same fields, plus `verdict`, `refused` and `reason`).

Exit codes: 0 when every open `before` finding is `absent_covered_needs_source_check` (and, with `--strict-source-witness`, has a witness); 1 when closure is refused for at least one finding; 2 for a usage problem, a file that cannot be read, JSON that is not valid (not UTF-8, a duplicate key, `NaN`) or a property this tool reads with the wrong shape. Exit 2 prints one `error:` line (characters outside printable ASCII escaped) and the usage line on stderr and nothing on stdout.

## Verdicts

| Verdict | Meaning |
|---|---|
| `still_open` | A matching `after` result is at the same place. |
| `relocated` | A matching `after` result is at a different file or line. |
| `suppressed` | The matching `after` result has a suppression with status `accepted` or no status. |
| `ambiguous_identity` | More than one `after` result matches. |
| `incomplete_run` | No match, and the `after` run is not shown complete. |
| `not_covered` | No match, and the `after` run is not shown to cover the file or the rule. |
| `absent_covered_needs_source_check` | No match in a complete, covered run with the rule active. Not proof of a fix. |

## Which findings are open

A `before` result is open when its `kind` is `fail` (the default), it is not suppressed (no suppression with status `accepted` or without a status) and its `baselineState` is not `absent`. Results with `underReview` or `rejected` suppressions are open. Other kinds (`pass`, `open`, `review`, `informational`, `notApplicable`) are not findings here.

## Matching

Only `after` results with the same tool (`tool.driver.name`), the same rule (`ruleId`, or `rule.id`), kind `fail` and a `baselineState` other than `absent` can match. A result with neither `ruleId` nor `rule.id` (only `ruleIndex`) stops the run with exit 2. Each log may have several runs, but only one run per tool.

1. Fingerprints: the two results have the same value for one fingerprint name (in `fingerprints` or in `partialFingerprints`).
2. Same place: the same artifact `uri` and `startLine` (the first location). A result with no location matches another with none. A changed fingerprint at the same place still counts, because a line hash changes when nearby code is edited.
3. Same message: the same artifact and the same `message.text` at another line.

The first step with any match decides. One match gives `still_open`, `relocated` or `suppressed`; two or more give `ambiguous_identity`. `matchKey` names the key used: `fingerprints.<name>=<value>`, `partialFingerprints.<name>=<value>`, `location:<uri>:<line>` or `message:<uri>`. Artifact paths are compared exactly as written; `uriBaseId` is not resolved. An `artifactLocation` with only an `index` uses that entry of `run.artifacts`.

## Scope rules (when nothing matches)

In this order:

- `incomplete_run` when an `after` invocation has `executionSuccessful: false`, the coverage manifest says `execution_successful: false`, the run has no `results` array (`null` means the tool did not start or did not begin its analysis), an invocation has no `executionSuccessful` or the run has no invocation (unless the coverage manifest says `execution_successful: true`), or any `toolExecutionNotifications` or `toolConfigurationNotifications` entry has level `error`.
- `not_covered` when the `after` log has no run from the tool, the coverage manifest marks it as a diff-filtered view, the finding has no artifact, the artifact is not selected, the rule is disabled, or the rule is not enabled.
- Otherwise `absent_covered_needs_source_check`.

A file is selected when it is listed in the coverage manifest `selected_files`, or, without that list, in the `after` run's `artifacts`. A driver rule (when `rule.toolComponent` is omitted, empty, or refers to `tool.driver`) is enabled when it is in the manifest `enabled_rules`, or, without that list, in `tool.driver.rules`. When a finding identifies an extension component through `rule.toolComponent` (`name`, `guid`, or `index` into `tool.extensions`), both result matching and rule coverage require that same extension component in the `after` run (a driver rule with the same `ruleId` or a flat manifest `enabled_rules` entry does not cover a missing extension component, and an extension rule does not cover a driver finding). A rule is disabled when its `defaultConfiguration.enabled` is `false` and no invocation override enables it, or when any `ruleConfigurationOverrides` entry sets `enabled: false`; a disabled rule stays disabled even when the manifest lists it. An override names its rule by `descriptor.id`, or by `descriptor.index` into `tool.driver.rules`; any other descriptor (for example one with `toolComponent`, even when `descriptor.id` is also set) stops the run with exit 2. An override that enables a rule applies only to `tool.driver.rules`: it does not add a rule that is not listed and does not enable a disabled `tool.extensions[].rules` entry.

## Coverage manifest

Some SARIF writers do not list the files they scanned or the rules they ran. `--coverage FILE` adds that evidence for one or more tools:

```json
{"version": 1, "runs": {"demo-lint": {"selected_files": ["src/app.py"], "enabled_rules": ["R1"], "execution_successful": true, "view": "raw"}}}
```

Every key inside a tool entry is optional, but a key that is given may not be `null`. `view` is `raw` (default) or `diff`; `diff` means the `after` log is a diff-filtered view, so no absence in it counts. Unknown keys, and tools with no run in the `after` log, stop the run with exit 2.

For example, `ruff` 0.8.4 with `--output-format sarif` writes no `invocations`, no `artifacts` and no fingerprints, and its `tool.driver.rules` lists only the rules that produced a result. Without a manifest, every absence in its output is `incomplete_run`. A manifest that lists the checked files, the selected rules and `execution_successful: true` lets an absence reach `absent_covered_needs_source_check`.

## Source witness

`--witness FILE` records that someone checked the source at a revision and found the finding fixed:

```json
{"version": 1, "witnesses": [{"tool": "demo-lint", "ruleId": "R1", "artifact": "src/app.py", "line": 12, "revision": "rev-2", "fixed": true}]}
```

A witness is matched by tool, rule, artifact and line of the `before` finding and is shown in `witness=`. It only applies to `absent_covered_needs_source_check`. With `--strict-source-witness`, that verdict without a witness is refused (exit 1).

## Samples

`samples/` holds one invented `before.sarif` (three open findings and one accepted suppression) and paired `after` logs that each differ from `after-clean.sarif` in one way:

```
python3 -B -m finding_closure_check samples/before.sarif samples/after-clean.sarif           # exit 0
python3 -B -m finding_closure_check samples/before.sarif samples/after-file-excluded.sarif   # not_covered, exit 1
python3 -B -m finding_closure_check samples/before.sarif samples/after-rule-disabled.sarif   # not_covered, exit 1
python3 -B -m finding_closure_check samples/before.sarif samples/after-failed-run.sarif      # incomplete_run, exit 1
python3 -B -m finding_closure_check samples/before.sarif samples/after-suppressed.sarif      # suppressed, exit 1
python3 -B -m finding_closure_check --coverage samples/diff-view-coverage.json samples/before.sarif samples/after-clean.sarif  # exit 1
python3 -B -m finding_closure_check samples/before.sarif samples/after-raw.sarif             # still_open, relocated, ambiguous_identity
python3 -B -m finding_closure_check --strict-source-witness --witness samples/witness.json samples/before.sarif samples/after-clean.sarif  # exit 0
```

`after-raw.sarif` is the unfiltered run that the diff view hid. `bash check` runs the unit tests and these commands offline.

## Not checked

Whether the code was really fixed, `uriBaseId` and `originalUriBaseIds`, `relatedLocations`, `threadFlows`, `run.policies`, `baselineGuid`, and SARIF schema rules this tool does not read. It does not run analyzers or call any code-scanning service.

## Background

The closure rule follows "Did the Finding Go Away? Evidence boundaries for closing automated code review findings" (arXiv:2612.02546), which separates four questions: did the tool examine the file, did the finding reach this view, is this the earlier finding, and was the source fixed. SARIF property names follow the OASIS SARIF 2.1.0 Errata 01 text.

## Quickstart

Run directly with `uvx` or install with `pipx` / `pip` (Python 3.9+, zero dependencies):

```sh
# Run without installing on your own SARIF files
uvx --from git+https://github.com/bde-labs/finding-closure-check finding-closure-check path/to/before.sarif path/to/after.sarif

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/finding-closure-check
finding-closure-check path/to/before.sarif path/to/after.sarif

# Or clone the repository and run on bundled samples
git clone https://github.com/bde-labs/finding-closure-check.git && cd finding-closure-check
python3 -B -m finding_closure_check samples/before.sarif samples/after-clean.sarif
```

## Contributing

Bug reports, sanitized edge-case fixtures, and rule ideas are welcome. Open an [issue](https://github.com/bde-labs/finding-closure-check/issues) or start a [discussion](https://github.com/bde-labs/finding-closure-check/discussions). Run `bash check` from the repository root to verify all tests offline.
