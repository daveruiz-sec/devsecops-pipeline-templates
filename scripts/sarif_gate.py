#!/usr/bin/env python3
"""Quality gate for SARIF results from Semgrep, Trivy, Checkov, Gitleaks, CodeQL, ...

* Reads one or more SARIF files.
* Normalizes severity to critical/high/medium/low from ``security-severity`` if present, else the SARIF level.
* Applies **expiring exceptions** from a JSON file; an expired exception stops working and is reported.
* Prints a Markdown summary (also appended to $GITHUB_STEP_SUMMARY when set).
* Exits 1 if any non-excepted finding is at or above ``--fail-on``.

Severity overrides, for tools whose SARIF carries no severity (Checkov marks every failure "error"):
    --tool-default Checkov=medium          tool-wide default when the result has no security-severity
    --rule-level CKV_AWS_20=high           force one rule's severity (wins over everything else)

Exceptions file (``.security-exceptions.json``), a list of objects:
    {"rule": "CKV_AWS_18", "path": "terraform/*.tf", "reason": "why", "owner": "me", "expires": "2027-03-01"}
``path`` is an optional glob; ``rule`` and ``reason`` and ``expires`` are required.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path

LEVELS = ["low", "medium", "high", "critical"]
LEVEL_FROM_SARIF = {"error": "high", "warning": "medium", "note": "low", "none": "low"}


@dataclass(frozen=True)
class Result:
    tool: str
    rule: str
    severity: str
    path: str
    line: int | None
    message: str


def severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def first_line(text: str | None) -> str:
    lines = (text or "").strip().splitlines()
    return lines[0][:200] if lines else ""


def parse_pairs(items: list[str] | None) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for item in items or []:
        key, sep, level = item.partition("=")
        if not sep or level not in LEVELS:
            raise ValueError(f"expected NAME=LEVEL with LEVEL in {LEVELS}, got {item!r}")
        pairs[key] = level
    return pairs


def load_results(
    sarif: dict, tool_defaults: dict[str, str] | None = None, rule_levels: dict[str, str] | None = None
) -> list[Result]:
    results: list[Result] = []
    for run in sarif.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        tool = driver.get("name", "unknown")
        rules = {r.get("id"): r for r in driver.get("rules", []) or []}
        for res in run.get("results", []) or []:
            rule_id = res.get("ruleId", "unknown")
            rule = rules.get(rule_id, {})
            props = {**(rule.get("properties") or {}), **(res.get("properties") or {})}
            level = res.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning"
            severity = LEVEL_FROM_SARIF.get(level, "medium")
            try:
                severity = severity_from_score(float(props["security-severity"]))
            except (KeyError, TypeError, ValueError):
                severity = (tool_defaults or {}).get(tool, severity)
            severity = (rule_levels or {}).get(rule_id, severity)
            location = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            results.append(
                Result(
                    tool=tool,
                    rule=rule_id,
                    severity=severity,
                    path=location.get("artifactLocation", {}).get("uri", ""),
                    line=location.get("region", {}).get("startLine"),
                    message=first_line(res.get("message", {}).get("text")),
                )
            )
    return results


def load_exceptions(raw: str, today: date) -> tuple[list[dict], list[str]]:
    """Return (active exceptions, problems). Expired or malformed exceptions are problems."""
    active: list[dict] = []
    problems: list[str] = []
    for i, item in enumerate(json.loads(raw)):
        missing = [k for k in ("rule", "reason", "expires") if not item.get(k)]
        if missing:
            problems.append(f"exception #{i + 1} is missing: {', '.join(missing)}")
            continue
        try:
            expires = date.fromisoformat(item["expires"])
        except ValueError:
            problems.append(f"exception #{i + 1} ({item['rule']}) has an invalid expires date")
            continue
        if expires < today:
            problems.append(
                f"exception for {item['rule']} expired on {item['expires']}: fix it or renew with a reason"
            )
            continue
        active.append(item)
    return active, problems


def is_excepted(result: Result, exceptions: list[dict]) -> bool:
    return any(
        ex["rule"] == result.rule and (not ex.get("path") or fnmatch.fnmatch(result.path, ex["path"]))
        for ex in exceptions
    )


def evaluate(
    results: list[Result], exceptions: list[dict], fail_on: str
) -> tuple[list[Result], list[Result]]:
    """Return (blocking, excepted)."""
    threshold = LEVELS.index(fail_on)
    blocking, excepted = [], []
    for result in results:
        if is_excepted(result, exceptions):
            excepted.append(result)
        elif LEVELS.index(result.severity) >= threshold:
            blocking.append(result)
    return blocking, excepted


def markdown(
    results: list[Result], blocking: list[Result], excepted: list[Result], problems: list[str], fail_on: str
) -> str:
    counts = {level: sum(r.severity == level for r in results) for level in reversed(LEVELS)}
    lines = [
        "## Security gate",
        "",
        f"**{len(results)} findings**: "
        + ", ".join(f"{n} {k}" for k, n in counts.items())
        + f". Gate: fail on **{fail_on}** or above. "
        + f"**{len(blocking)} blocking**, {len(excepted)} excepted.",
        "",
    ]
    for problem in problems:
        lines.append(f"- :warning: {problem}")
    if blocking:
        lines += ["", "| Severity | Tool | Rule | Location | Message |", "|---|---|---|---|---|"]
        for r in sorted(blocking, key=lambda r: -LEVELS.index(r.severity)):
            where = f"{r.path}:{r.line}" if r.line else r.path
            lines.append(
                f"| {r.severity} | {r.tool} | `{r.rule}` | `{where}` | {r.message.replace('|', '/')} |"
            )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("sarif", nargs="+", help="SARIF files (globs expanded by the shell)")
    parser.add_argument("--fail-on", choices=LEVELS, default="high")
    parser.add_argument("--exceptions", default=".security-exceptions.json")
    parser.add_argument("--tool-default", action="append", metavar="TOOL=LEVEL")
    parser.add_argument("--rule-level", action="append", metavar="RULE=LEVEL")
    parser.add_argument("--today", help="override today's date (YYYY-MM-DD), for tests")
    args = parser.parse_args(argv)

    try:
        tool_defaults, rule_levels = parse_pairs(args.tool_default), parse_pairs(args.rule_level)
    except ValueError as exc:
        parser.error(str(exc))
    results: list[Result] = []
    for path in args.sarif:
        sarif = json.loads(Path(path).read_text(encoding="utf-8"))
        results.extend(load_results(sarif, tool_defaults, rule_levels))

    exceptions, problems = [], []
    exc_path = Path(args.exceptions)
    if exc_path.exists():
        today = date.fromisoformat(args.today) if args.today else date.today()
        exceptions, problems = load_exceptions(exc_path.read_text(encoding="utf-8"), today)

    blocking, excepted = evaluate(results, exceptions, args.fail_on)
    report = markdown(results, blocking, excepted, problems, args.fail_on)
    print(report)
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write(report + "\n")

    return 1 if blocking or problems else 0


if __name__ == "__main__":
    sys.exit(main())
