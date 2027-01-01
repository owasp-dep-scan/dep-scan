"""Plain-language wording of the verdict, shared by every output.

The verdict sentence in ``depscan.focus.json`` and the console, HTML,
Markdown and ``depscan why`` views all take their words from here, so a
reader sees the same sentence wherever the verdict appears.
"""

from typing import Any, Dict, List, Mapping, Optional


#: Plain words for each exclusion reason, for sentences and tables a person
#: reads. The reason keys stay in the documents.
EXCLUSION_WORDS = {
    "triaged": "triaged",
    "not-assessed": "not assessed",
    "below-cap": "beyond the focus limit",
    "same-upgrade": "fixed by an upgrade in focus",
    "unreachable": "not reached",
    "shielded": "behind a proven barrier",
    "informational": "informational",
    "no-matching-rule": "low priority",
}


def _count(n: int, noun: str) -> str:
    return f"{n:,} {noun}" if n == 1 else f"{n:,} {noun}s"


def exclusion_summary(by_reason: Mapping[str, Any]) -> str:
    """``27 low priority and 3 triaged`` from the verdict's excludedByReason,
    leaving out zero counts."""
    parts = [
        f"{int(n):,} {EXCLUSION_WORDS.get(str(k), str(k))}"
        for k, n in by_reason.items()
        if isinstance(n, int) and n
    ]
    if len(parts) <= 1:
        return "".join(parts)
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def same_upgrade_count(verdict: Mapping[str, Any]) -> int:
    """How many findings the items in focus stand for, besides themselves."""
    by_reason = verdict.get("excludedByReason")
    count = by_reason.get("same-upgrade") if isinstance(by_reason, Mapping) else 0
    return count if isinstance(count, int) and count > 0 else 0


def beyond_limit(verdict: Mapping[str, Any]) -> int:
    """How many findings match the focus rules and are neither listed nor
    behind a listed one."""
    counts = [verdict.get(key) for key in ("candidates", "focusCount")]
    candidates, listed = (n if isinstance(n, int) and n > 0 else 0 for n in counts)
    return max(0, candidates - listed - same_upgrade_count(verdict))


def inventory_failures(manifest: Optional[Mapping[str, Any]]) -> Dict[str, str]:
    """The project types whose inventory failed, in whole or in part, with
    the reason, from the inventory stages of the scan manifest."""
    failures: Dict[str, str] = {}
    for stage in (manifest or {}).get("stages") or []:
        if isinstance(stage, Mapping) and stage.get("name") == "inventory":
            if reason := stage.get("inventoryFailure"):
                failures.setdefault(str(stage.get("projectType") or "unknown"), str(reason))
    return failures


def no_vulnerabilities_line(
    project_type: str,
    *,
    searchable: Optional[int] = None,
    unchecked: Optional[int] = 0,
    failure: Optional[str] = None,
) -> str:
    """The result line of a project type without a vulnerability finding.

    ``searchable`` is the number of components with an identifier the
    database is searched by, ``None`` when it is not known. ``unchecked`` is
    the number of those the database could not check, ``None`` when there are
    some and the number is not known. ``failure`` says why the inventory of
    the type failed. The line reads as a clean result only when the inventory
    did not fail and there was something to check."""
    named = "" if project_type == "bom" else f" for project type '{project_type}'"
    if failure:
        owner = "the BOM" if project_type == "bom" else f"project type '{project_type}'"
        reason = failure.rstrip(". ")
        if searchable == 0:
            return f"The components of {owner} could not be checked for vulnerabilities: {reason}."
        checked = "the components that were checked"
        if searchable is not None and unchecked is not None and searchable > unchecked:
            checked = f"the {_count(searchable - unchecked, 'component')} that could be checked"
        return (
            f"The components of {owner} could not all be checked for vulnerabilities: "
            f"{reason}. None was found in {checked}."
        )
    if searchable == 0:
        return (
            f"No components to check for vulnerabilities{named}: the BOM lists none with an "
            "identifier the database is searched by (a package URL or a CPE)."
        )
    if unchecked is None:
        return f"No vulnerabilities found{named} among the components the database checked."
    if unchecked:
        verb = "was" if unchecked == 1 else "were"
        return (
            f"No vulnerabilities found{named} among the components the database "
            f"checked; {_count(unchecked, 'component')} {verb} not checked."
        )
    return f"No vulnerabilities found{named}."


def coverage_sentence(verdict: Mapping[str, Any]) -> str:
    """What could not be assessed, or an empty string when everything was."""
    na_findings = int(verdict.get("notAssessedFindings") or 0)
    na_stages = int(verdict.get("notAssessedStagesTotal") or 0)
    unchecked = int(verdict.get("notAssessedComponents") or 0)
    parts = []
    if unchecked:
        verb = "was" if unchecked == 1 else "were"
        parts.append(f"{_count(unchecked, 'component')} {verb} not checked by the database")
    if na_findings:
        verb = "was" if na_findings == 1 else "were"
        parts.append(f"{_count(na_findings, 'finding')} {verb} not assessed")
    if na_stages:
        noun = "analysis step" if na_stages == 1 else "analysis steps"
        verb = "did not run or was" if na_stages == 1 else "did not run or were"
        parts.append(f"{na_stages:,} {noun} {verb} incomplete")
    sentences = []
    if types := [str(name) for name in verdict.get("incompleteInventories") or []]:
        noun = "project type" if len(types) == 1 else "project types"
        sentences.append(
            f"The inventory of {noun} {', '.join(types)} failed, so components may be "
            "missing from the scan."
        )
    if parts:
        text = " and ".join(parts)
        sentences.append(text[0].upper() + text[1:] + ".")
    return " ".join(sentences)


def unevaluated_words(expectations: Any) -> str:
    """``1 requirement and 2 expectations not evaluated`` from a
    ``depscan-expectations`` document, or an empty string when every entry
    was evaluated."""
    if not isinstance(expectations, Mapping):
        return ""
    results = expectations.get("results")
    kinds = [
        str(result.get("kind"))
        for result in (results if isinstance(results, list) else [])
        if isinstance(result, Mapping) and result.get("status") == "not_evaluated"
    ]
    parts = [
        _count(kinds.count(kind), noun)
        for kind, noun in (("require", "requirement"), ("expect", "expectation"))
        if kind in kinds
    ]
    return f"{' and '.join(parts)} not evaluated" if parts else ""


def gate_sentence(gate: Mapping[str, Any], unevaluated: str = "") -> str:
    """The policy gate's result in one sentence, or an empty string when no
    gate ran. ``unevaluated`` is :func:`unevaluated_words` of the gate
    result; a gate that passed says it."""
    if not gate.get("ran"):
        return ""
    status = gate.get("status")
    exit_code = gate.get("exitCode")
    code = f" (exit code {exit_code})" if isinstance(exit_code, int) and exit_code else ""
    if status == "pass":
        skipped = f" with {unevaluated}" if unevaluated else ""
        return f"The policy gate passed{skipped}{code}."
    if status == "warn":
        warned = int(gate.get("warned") or 0)
        skipped = f" and {unevaluated}" if unevaluated else ""
        return f"The policy gate passed with {_count(warned, 'warning')}{skipped}{code}."
    if status == "not-assessed":
        missing = int(gate.get("requireFailed") or 0)
        noun = "requirement" if missing == 1 else "requirements"
        return f"The policy gate failed: {missing:,} {noun} had no data to check{code}."
    if status == "fail":
        failed = int(gate.get("failed") or 0)
        if failed:
            verb = "check" if failed == 1 else "checks"
            return f"The policy gate failed: {failed:,} {verb} did not pass{code}."
        return f"The policy gate failed{code}."
    return f"The policy gate ended with status {status}{code}."


def verdict_sentence(verdict: Mapping[str, Any], unevaluated: str = "") -> str:
    """Build the deterministic verdict sentence from counts alone.

    The sentence states the number of findings that need attention, even
    when it is none, and names what could not be assessed whenever anything
    was not, so an empty focus set is never read as a clean scan. Counts of
    zero are otherwise left out.
    """
    total = int(verdict["total"])
    candidates = int(verdict["candidates"])
    focus_count = int(verdict["focusCount"])
    gate = verdict["gate"]
    baseline = verdict["baseline"]

    parts: List[str] = []
    if total == 0 and int(verdict.get("notAssessedComponents") or 0):
        parts.append("No findings need your attention among the components the database checked.")
    elif total == 0 and verdict.get("incompleteInventories"):
        parts.append("No findings need your attention among what the scan could check.")
    elif total == 0:
        parts.append("No findings need your attention: the scan found none.")
    elif focus_count == 0:
        parts.append(f"No findings need your attention, out of {total:,} found.")
    elif candidates > focus_count:
        first = "the first " if beyond_limit(verdict) else ""
        verb = "is" if focus_count == 1 else "are"
        text = (
            f"{candidates:,} of {_count(total, 'finding')} need your attention; "
            f"{first}{focus_count:,} {verb} listed"
        )
        if shared := same_upgrade_count(verdict):
            needs = "needs" if shared == 1 else "need"
            upgrades = "upgrade" if focus_count == 1 else "upgrades"
            text += f", and {shared:,} more {needs} the same {upgrades}"
        parts.append(f"{text}.")
    else:
        verb = "needs" if focus_count == 1 else "need"
        if focus_count == total:
            parts.append(f"{_count(total, 'finding')} {verb} your attention.")
        else:
            parts.append(f"{focus_count:,} of {_count(total, 'finding')} {verb} your attention.")

    gate_text = gate_sentence(gate, unevaluated)
    if gate_text:
        parts.append(gate_text)
    if baseline.get("used"):
        new = int(baseline.get("new") or 0)
        if new == 0:
            parts.append("Nothing is new since the baseline.")
        else:
            verb = "is" if new == 1 else "are"
            parts.append(f"{_count(new, 'finding')} {verb} new since the baseline.")
    coverage = coverage_sentence(verdict)
    if coverage:
        parts.append(coverage)
    return " ".join(parts)
