"""Troubleshoot how cdxgen builds one project.

``depscan doctor --project <directory>`` runs cdxgen with its build
introspection over the directory and prints what cdxgen says stood in the way
of a complete BOM: the command that failed, the cause, the tool's own output
and the fixes, best first. The run takes its options from the scan's own
parser, so ``depscan.toml``, offline mode and the internal package patterns
apply as they do in a scan. The BOM goes to a temporary directory and is
dropped; only ``--install-deps`` lets the package managers and build tools
write into the project.

Java projects often need one particular JDK, which cdxgen's report does not
name, so the document also carries the Java version the project declares and
the one the run used.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from depscan.lib.atom_coverage import source_languages
from depscan.lib.logger import LOG
from xbom_lib.events import clean_line
from xbom_lib.process import build_command, find_executable, tool_env

#: How much of a build file is read for a declared Java version.
_MAX_BUILD_FILE_BYTES = 1024 * 1024

_VERSION = r"(?:1\.)?(\d{1,2})\b"

#: Where a project states its Java version, the most deliberate place first:
#: the file name and the patterns that read the major version from it. The
#: files belong to the scanned project, so no pattern may try the same run of
#: characters twice.
_JAVA_VERSION_FILES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    (".sdkmanrc", (rf"(?m)^[ \t]*java[ \t]*=[ \t]*{_VERSION}",)),
    (".java-version", (rf"(?m)^[ \t]*(?:[a-z][a-z-]*-)?{_VERSION}",)),
    (".tool-versions", (rf"(?m)^[ \t]*java[ \t]+(?:[a-z][a-z-]*-)?{_VERSION}",)),
    (
        "pom.xml",
        (
            rf"<maven\.compiler\.release>\s*{_VERSION}",
            rf"<java\.version>\s*{_VERSION}",
            rf"<maven\.compiler\.source>\s*{_VERSION}",
            rf"<release>\s*{_VERSION}\s*</release>",
            rf"<source>\s*{_VERSION}\s*</source>",
        ),
    ),
    *(
        (
            name,
            (
                rf"JavaLanguageVersion\.of\(\s*{_VERSION}",
                rf"jvmToolchain\(\s*{_VERSION}",
                r"sourceCompatibility[ \t]*(?:=[ \t]*)?[\"']?(?:JavaVersion\.VERSION_)?(?:1[._])?(\d{1,2})\b",
            ),
        )
        for name in ("build.gradle", "build.gradle.kts")
    ),
)

_JAVA_OUTPUT_VERSION = re.compile(rf'version "{_VERSION}')


def _without_xml_comments(text: str) -> str:
    """``text`` without its XML comments. One that never ends hides the rest."""
    kept: List[str] = []
    position = 0
    while (start := text.find("<!--", position)) >= 0:
        kept.append(text[position:start])
        end = text.find("-->", start + 4)
        if end < 0:
            return "".join(kept)
        position = end + 3
    return "".join([*kept, text[position:]])


def declared_java(project: str) -> Optional[Dict[str, str]]:
    """The major Java version the project's own files declare and the file
    that says so, or None when no file at its root does."""
    for name, patterns in _JAVA_VERSION_FILES:
        path = os.path.join(project, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fp:
                text = fp.read(_MAX_BUILD_FILE_BYTES)
        except OSError:
            continue
        if name == "pom.xml":
            text = _without_xml_comments(text)
        for pattern in patterns:
            found = re.search(pattern, text)
            if found:
                return {"version": found.group(1), "file": name}
    return None


def active_java() -> Dict[str, Optional[str]]:
    """The java the build tools start: the one in ``JAVA_HOME`` when it is
    set, else the one on ``PATH``. ``reason`` says why there is no version."""
    home = os.environ.get("JAVA_HOME")
    if home:
        source = "JAVA_HOME"
        path = find_executable(os.path.join(home, "bin", "java")) if os.path.isabs(home) else None
        missing = "JAVA_HOME does not point at a JDK"
    else:
        source = "PATH"
        path = find_executable("java")
        missing = "there is no java on PATH and JAVA_HOME is not set"
    if not path or not os.path.isabs(path):
        return {"version": None, "source": source, "reason": missing}
    try:
        done = subprocess.run(
            build_command([path, "-version"]),
            env=tool_env(),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=20,
            cwd=tempfile.gettempdir(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"version": None, "source": source, "reason": f"java could not run: {exc}"}
    found = _JAVA_OUTPUT_VERSION.search(done.stderr + done.stdout)
    if done.returncode != 0 or not found:
        return {"version": None, "source": source, "reason": "java -version gave no version"}
    return {"version": found.group(1), "source": source, "reason": None}


def _scan_options(project: str, project_types: List[str], install_deps: bool) -> Dict[str, Any]:
    """The options a scan of ``project`` would hand to cdxgen."""
    from depscan.commands import build_parser
    from depscan.commands import checks as checks_table
    from depscan.commands.scan import scan_namespace
    from depscan.lib import internal_settings

    tokens = ["scan", project, "-t", *project_types]
    if install_deps:
        tokens.append("--install-deps")
    args = build_parser().parse_args(tokens)
    namespace = scan_namespace(args, resolution=checks_table.resolve(args))
    options = dict(vars(namespace))
    options.update(
        project_type=list(project_types),
        internal_packages=internal_settings.settings_from_options(namespace),
        # The build is what is being checked, so the slices and the evidence
        # passes a scan adds after it are left out.
        profile="generic",
        slices=False,
        deep=False,
        lifecycles=[],
        techniques=[],
        explain=False,
    )
    return options


def check_build(
    project: str, project_types: List[str], install_deps: bool = False
) -> Dict[str, Any]:
    """Run cdxgen's introspection over ``project`` and return the document
    :func:`render_text` prints. ``introspection`` is cdxgen's own report, or
    None with a ``reason`` when cdxgen wrote none."""
    from xbom_lib.cdxgen import CdxgenGenerator, build_output_env

    project = os.path.realpath(project)
    options = _scan_options(project, project_types, install_deps)
    document: Dict[str, Any] = {
        "project": project,
        "projectTypes": list(project_types),
        "installDeps": bool(options.get("install_deps")),
        "introspection": None,
        "reason": None,
    }
    if any("Java" in source_languages(name, project) for name in project_types):
        document["java"] = {"declared": declared_java(project), "active": active_java()}
    work = tempfile.mkdtemp(prefix="depscan-doctor-", dir=os.getenv("DEPSCAN_TEMP_DIR"))
    saved: Dict[str, Optional[str]] = {}
    try:
        if not document["installDeps"]:
            for name, value in build_output_env(work).items():
                saved[name] = os.environ.get(name)
                os.environ[name] = value
        bom_file = os.path.join(work, "sbom.cdx.json")
        result = CdxgenGenerator(project, bom_file, logger=LOG, options=options).generate()
        try:
            with open(f"{bom_file}.introspection.json", encoding="utf-8") as fp:
                report = json.load(fp)
        except (OSError, ValueError):
            report = None
        if isinstance(report, dict) and isinstance(report.get("overall"), dict):
            document["introspection"] = report
        else:
            lines = [clean_line(line) for line in str(result.command_output or "").splitlines()]
            last = next((line for line in reversed(lines) if line), "")
            document["reason"] = "cdxgen wrote no introspection report" + (
                f": {last}" if last else ""
            )
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        shutil.rmtree(work, ignore_errors=True)
    return document


def _dicts(value: Any) -> List[Dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _java_lines(java: Dict[str, Any], needs_fix: bool) -> List[str]:
    declared, active = java.get("declared"), java["active"]
    lines = []
    if active["version"]:
        lines.append(f"  Java in use: {active['version']} (from {active['source']})")
    else:
        lines.append(f"  Java in use: none, {active['reason']}")
    if declared:
        lines.append(f"  Java the project declares: {declared['version']} ({declared['file']})")
        if needs_fix and active["version"] != declared["version"]:
            lines.append(
                f"    Set JAVA_HOME to a JDK {declared['version']} and run this again if the build "
                "needs that version."
            )
    return lines


def _fix_lines(number: int, fix: Dict[str, Any]) -> List[str]:
    evidence = fix.get("evidence") if isinstance(fix.get("evidence"), dict) else {}
    lines = [f"  {number}. {clean_line(str(fix.get('summary') or fix.get('remediationId')))}"]
    if evidence.get("failedCommand"):
        lines.append(f"     Command: {clean_line(str(evidence['failedCommand']))}")
    cause = evidence.get("cause") or fix.get("guidance")
    if cause:
        lines.append(f"     Cause: {clean_line(str(cause))}")
    output = [clean_line(line) for line in str(evidence.get("outputExcerpt") or "").splitlines()]
    if any(output):
        lines.append("     Output:")
        lines += [f"       {line}" for line in output if line]
    commands = []
    for action in _dicts(fix.get("actions")):
        command = action.get("windows") if os.name == "nt" else None
        command = command or action.get("command")
        if command:
            command = re.sub(r"\{\{(\w+)\}\}", r"<\1>", clean_line(str(command)))
            commands.append(command)
    if commands:
        lines.append("     Try:")
        lines += [f"       {command}" for command in commands]
    return lines


def render_text(document: Dict[str, Any]) -> str:
    """The document for a person to read."""
    lines = [f"Build check of {document['project']} ({', '.join(document['projectTypes'])})"]
    report = document["introspection"]
    fixes = _dicts((report or {}).get("remediation"))
    if report is None:
        lines.append(f"  Not checked: {document['reason']}")
    else:
        overall = report["overall"]
        lines.append(f"  cdxgen's rating: {overall.get('tier')}, {overall.get('score')}/100")
    if document.get("java"):
        lines += _java_lines(document["java"], report is None or bool(fixes))
    if report is not None:
        lines.append("")
        if fixes:
            lines.append("What to fix, best first")
            for number, fix in enumerate(fixes, 1):
                lines += _fix_lines(number, fix)
        else:
            lines.append("cdxgen found nothing to fix.")
        notes = [
            clean_line(str(note.get("detail")))
            for note in _dicts(report.get("observations"))
            if note.get("kind") == "command.failed" and note.get("detail")
        ]
        if notes:
            lines += ["", "Also seen"] + [f"  {note}" for note in notes]
    if not document["installDeps"]:
        lines += [
            "",
            "Dependencies were not installed, as in a default scan, so a problem that only an "
            "install meets does not show here.",
            "Add --install-deps to check that too. It installs what the project declares, which "
            "can write into the project.",
        ]
        if document.get("java"):
            lines.append(
                "cdxgen links Maven packages to Java source only after an install, so a scan "
                "without --install-deps finds less reach."
            )
    return "\n".join(lines)
