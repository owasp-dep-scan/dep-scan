"""The workspace question corpus: questions about a workspace scan,
answered through the ``depscan mcp`` server and scored by exact match.

The questions and their expected answers live in
``contrib/corpus/labels/workspace-questions.json``; the answers were
checked by hand from the workspace copy's sources at the commits the file
records, before the scan ran. This runner is an MCP client: it starts
``depscan mcp`` over stdio, asks every question through the protocol, and
compares the answer's document against the expectation, never reading the
store itself.

Usage::

    uv run python contrib/corpus/workspace_questions.py \
        --scan-dir ~/sandbox/p24c/out \
        --questions contrib/corpus/labels/workspace-questions.json

Every question's ``arguments`` spell ``{scan_dir}`` where the scan
directory goes. A result that exceeds the response budget arrives as the
documented spill envelope (``{"file", "count"}``); the client reads the
spilled file, which the server wrote inside the scan directory.

The server is confined to the scan directory and, with ``--workspace``,
the workspace root. ``--only`` asks a comma-separated list of question ids
(or id prefixes such as ``q16``); ``--json`` writes every result row, with
the number of questions asked, to a file.

Exit code 0 when every question matched; 1 when any answer differed, with
one line per miss naming the question, the expectation and the answer; 2
when the run itself failed (the server could not start, a call raised), in
which case no results file is written.
"""

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path


def _depscan_command() -> list:
    """The ``depscan`` command of the environment the runner runs in."""
    candidate = Path(sys.executable).parent / "depscan"
    if candidate.is_file():
        return [str(candidate)]
    from shutil import which

    found = which("depscan")
    if not found:
        raise SystemExit(
            "no depscan command next to the running interpreter or on PATH; "
            "run this script with the same interpreter dep-scan is installed in"
        )
    return [found]


def _document_of(result, scan_dir: Path):
    """The answer document of one tool result, spill envelope included."""
    text = result.content[0].text
    document = json.loads(text)
    if isinstance(document, dict) and "file" in document and "count" in document:
        spilled = Path(document["file"])
        if not spilled.is_absolute():
            spilled = Path(scan_dir) / spilled
        document = json.loads(spilled.read_text(encoding="utf-8"))
    return document


def _answer_values(check: dict, document):
    """The values of the answer the check compares, as the check's kind
    reads them."""
    kind = check["kind"]
    if kind == "unitNames":
        if "records" in document:
            # An evidence answer: the units of the records' raw reports.
            return sorted(
                {
                    record.get("artifactUnit")
                    for record in document.get("records") or []
                    if record.get("artifactUnit")
                }
            )
        return sorted(entry["name"] for entry in document.get("repositories") or [])
    if kind in ("duplicateNames", "excludedPaths"):
        key = {
            "duplicateNames": "duplicates",
            "excludedPaths": "excludedDirectories",
        }[kind]
        name_key = "path" if kind == "excludedPaths" else "name"
        return sorted(entry[name_key] for entry in document.get(key) or [])
    if kind == "unitNamesWithRemote":
        return sorted(
            entry["name"]
            for entry in document.get("repositories") or []
            if entry.get("remote") == check["remote"]
        )
    if kind == "unitOfToken":
        for entry in document.get("projects") or []:
            if entry.get("token") == check["token"]:
                return entry.get("unit")
        return None
    if kind == "projectTypesOfUnit":
        wanted = check["unit"]
        return sorted(
            {
                entry.get("projectType")
                for entry in document.get("projects") or []
                if entry.get("unit") == wanted
                and entry.get("success")
                and "fixture" not in str(entry.get("reason") or "")
            }
        )
    if kind == "count":
        what = check.get("of") or ""
        if what == "repositories":
            return len(document.get("repositories") or [])
        if what == "projects with success true":
            return sum(1 for entry in document.get("projects") or [] if entry.get("success"))
        if what.endswith("naming a fixture") or what.endswith("whose reason names a fixture"):
            project_type = check.get("projectType")
            return sum(
                1
                for entry in document.get("projects") or []
                if "fixture" in str(entry.get("reason") or "")
                and (project_type is None or entry.get("projectType") == project_type)
            )
        return None
    if kind == "boolean":
        return _boolean_answer(check, document)
    if kind == "tokensOfUnit":
        wanted = check["unit"]
        return sorted(
            entry.get("token")
            for entry in document.get("projects") or []
            if entry.get("unit") == wanted
            and entry.get("success")
            and "fixture" not in str(entry.get("reason") or "")
        )
    if kind in ("fileNames", "lines", "tokens", "sources", "linesOfFirstFile"):
        records = document.get("records") or []
        if kind == "fileNames":
            # A record with no location is evidence from a whole report; a
            # use of a package names a file, so only located records count.
            return sorted({_file_of(record) for record in records if record.get("locations")})
        if kind == "lines":
            # file:line strings, ordered by file and then by line number, the
            # order the label file writes them in.
            located = {
                (location["file"], location["line"])
                for record in records
                for location in record.get("locations") or []
                if location.get("file") and isinstance(location.get("line"), int)
            }
            return [f"{file_name}:{line}" for file_name, line in sorted(located)]
        if kind == "linesOfFirstFile":
            file_name = None
            lines = set()
            for record in records:
                for location in record.get("locations") or []:
                    file_name = file_name or location.get("file")
                    if location.get("file") == file_name:
                        lines.add(location.get("line"))
            return sorted(line for line in lines if line is not None)
        if kind == "tokens":
            return sorted(
                {record.get("artifactToken") for record in records if record.get("artifactToken")}
            )
        if kind == "sources":
            return sorted({record.get("source") for record in records if record.get("source")})
    return None


def _file_of(record):
    """The file of a record's first location, or its source when the record
    carries no location."""
    locations = record.get("locations") or []
    if locations and locations[0].get("file"):
        return locations[0]["file"]
    return record.get("source")


def _boolean_answer(check: dict, document):
    """The boolean the check's ``of`` sentence asks about, read from the
    answer document. Every sentence the corpus uses has its own branch
    here; a sentence with no branch is a scorer gap and answers None."""
    question = check.get("of") or ""
    if "named in excludedDirectories" in question:
        needle = check.get("_needle") or ""
        return needle in [entry.get("path") for entry in document.get("excludedDirectories") or []]
    if "the answer carries at least one record" in question:
        return len(document.get("records") or []) > 0
    if "the answer carries no record" in question:
        return len(document.get("records") or []) == 0
    if question.startswith("both names appear in repositories"):
        repositories = document.get("repositories") or []
        by_name = {entry.get("name"): entry.get("commit") for entry in repositories}
        return (
            "cdxgen" in by_name
            and "wt-master-cmp" in by_name
            and by_name["cdxgen"] != by_name["wt-master-cmp"]
        )
    marker = " has a project of type "
    if marker in question:
        unit = question.split(marker)[0].replace("unit ", "", 1)
        project_type = question.split(marker)[1].split()[0]
        return any(
            entry.get("unit") == unit
            and entry.get("projectType") == project_type
            and entry.get("success")
            for entry in document.get("projects") or []
        )
    if "reason naming a fixture" in question:
        unit = None
        if "of unit " in question:
            unit = question.split("of unit ", 1)[1].split()[0]
        return any(
            entry.get("success") is False
            and "fixture" in str(entry.get("reason") or "")
            and (unit is None or entry.get("unit") == unit)
            for entry in document.get("projects") or []
        )
    return None


async def _ask_all(server_command, allow_dirs, questions, scan_dir: Path):
    """Every question's answer document, over one MCP session confined to
    the ``allow_dirs`` roots."""
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    parameters = StdioServerParameters(
        command=server_command[0],
        args=[
            *server_command[1:],
            "mcp",
            *(part for root in allow_dirs for part in ("--allow-dir", str(root))),
        ],
        env={**os.environ},
    )
    answers = {}
    async with stdio_client(parameters) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            for question in questions:
                arguments = {
                    key: (scan_dir_str(value, scan_dir) if isinstance(value, str) else value)
                    for key, value in question["arguments"].items()
                }
                # A question that asks about a needle inside the document
                # (the excluded directory question) carries it on the check.
                result = await session.call_tool(question["tool"], arguments)
                if result.is_error:
                    answers[question["id"]] = {
                        "error": [content.text for content in result.content]
                    }
                    continue
                document = _document_of(result, scan_dir)
                # The list tools page at 200; a workspace's projects file
                # holds more rows than a page, so follow nextCursor to the
                # end and merge the lists the checks read.
                while isinstance(document, dict) and document.get("nextCursor"):
                    arguments = {
                        **arguments,
                        "cursor": document["nextCursor"],
                    }
                    result = await session.call_tool(question["tool"], arguments)
                    if result.is_error:
                        document = {
                            **document,
                            "error": [content.text for content in result.content],
                        }
                        break
                    page = _document_of(result, scan_dir)
                    merged = dict(page)
                    for key in ("projects", "records"):
                        if key in document and key in page:
                            merged[key] = [*document[key], *page[key]]
                    document = merged
                answers[question["id"]] = document
    return answers


def scan_dir_str(value: str, scan_dir: Path) -> str:
    if value == "{scan_dir}":
        return str(scan_dir)
    return value


def score(questions, answers) -> list:
    """One result row per question, exact match against the expectation."""
    results = []
    for question in questions:
        check = question["check"]
        document = answers.get(question["id"])
        if document is None or (isinstance(document, dict) and "error" in document):
            results.append(
                {
                    "id": question["id"],
                    "passed": False,
                    "expected": check.get("equals"),
                    "actual": document,
                    "why": "the tool call failed",
                }
            )
            continue
        if check["kind"] == "boolean" and "named in excludedDirectories" in (
            check.get("of") or ""
        ):
            # The needle travels with the question: the excluded directory
            # the sentence asks about.
            check = dict(check)
            needle = None
            for name in _needle_of(question):
                check["_needle"] = name
                needle = name
            actual = _boolean_answer(check, document)
            expected = check["equals"]
            passed = actual == expected and needle is not None
            results.append(
                {
                    "id": question["id"],
                    "passed": passed,
                    "expected": expected,
                    "actual": actual,
                    "why": "" if passed else "the directory is not in excludedDirectories",
                }
            )
            continue
        actual = _answer_values(check, document)
        expected = check["equals"]
        passed = actual == expected
        results.append(
            {
                "id": question["id"],
                "passed": passed,
                "expected": expected,
                "actual": actual,
                "why": "" if passed else "the answer differs from the hand-checked expectation",
            }
        )
    return results


def _needle_of(question):
    """The excluded directory a boolean question asks about."""
    import re

    text = question["question"]
    match = re.search(r"directory (\S+) ", text)
    if match:
        return [match.group(1).rstrip("?")]
    return []


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scan-dir", required=True, help="the workspace scan directory")
    parser.add_argument(
        "--questions",
        default=str(Path(__file__).parent / "labels" / "workspace-questions.json"),
        help="the questions document",
    )
    parser.add_argument("--workspace", help="the workspace root the scan ran over")
    parser.add_argument("--only", help="comma-separated question ids or id prefixes to ask")
    parser.add_argument("--json", dest="json_out", help="write the result rows to this file")
    args = parser.parse_args()

    document = json.loads(Path(args.questions).read_text(encoding="utf-8"))
    scan_dir = Path(args.scan_dir).resolve()
    questions = document["questions"]
    if args.only:
        wanted = [part.strip() for part in args.only.split(",") if part.strip()]
        questions = [
            question
            for question in questions
            if any(
                question["id"] == want or question["id"].startswith(want + "-") for want in wanted
            )
        ]
    allow_dirs = [scan_dir]
    if args.workspace:
        allow_dirs.append(Path(args.workspace).resolve())
    command = _depscan_command()
    try:
        answers = asyncio.run(_ask_all(command, allow_dirs, questions, scan_dir))
        results = score(questions, answers)
    except Exception as exc:  # noqa: BLE001 - a failed run is its own exit code
        print(f"the question run failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    passed = sum(1 for result in results if result["passed"])
    roots = " ".join(f"--allow-dir {root}" for root in allow_dirs)
    print(
        f"{passed} of {len(results)} workspace questions answered exactly "
        f"(mcp server: {' '.join(command)} mcp {roots})"
    )
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps({"asked": len(results), "results": results}, indent=1) + "\n",
            encoding="utf-8",
        )
    for result in results:
        if not result["passed"]:
            print(f"MISS {result['id']}: expected {json.dumps(result['expected'])}")
            print(f"      actual {json.dumps(result['actual'])}")
            if result["why"]:
                print(f"      {result['why']}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
