import contextlib
import glob
import inspect
import os
import posixpath
import re
import shutil
import sys
import tempfile
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import unquote_plus

from analysis_lib.evidence.adapters import AdapterResult, not_assessed
from custom_json_diff.lib.utils import json_load, json_dump
from defusedxml.ElementTree import parse
from xbom_lib import tool_settings
from xbom_lib.cdxgen import (
    CdxgenGenerator,
    CdxgenImageBasedGenerator,
    CdxgenServerGenerator,
    cdxgen_install_hint,
    cdxgen_timeout_hint,
    deep_enabled,
    find_cdxgen_cmd,
    remove_stale_slices,
    resource_path as xbom_resource_path,
)
from depscan.cli_options import DEFAULT_SPEC_VERSION
from depscan.lib.config import (
    DOSAI_PATTERN_PACKS_DEFAULT,
    DOSAI_REACHABLES_SLICE_FILE,
    GOLEM_DEFAULT_CALLGRAPH_MODE,
    GOLEM_DEFAULT_DATAFLOW_MODE,
    GOLEM_REACHABLES_SLICE_FILE,
    KOSI_DEFAULT_BACKEND,
    KOSI_REACHABLES_SLICE_FILE,
    RUSI_DEFAULT_BACKEND,
    RUSI_DEFAULT_CALLGRAPH_MODE,
    RUSI_DEFAULT_DATAFLOW_MODE,
    RUSI_REACHABLES_SLICE_FILE,
    SEMANTIC_REACHABILITY_ANALYZER,
    UNIVERSAL_SCAN_TYPE,
)
from depscan.lib.dotnet_restore import restore_gaps, restore_outputs
from depscan.lib.exclusions import ExclusionSet, kept_targets, project_roots
from depscan.lib.logger import LOG
from depscan.lib.progress import tool_activity
from depscan.lib.utils import cleanup_license_string
from dataclasses import dataclass, field, replace as dataclass_replace
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from depscan.lib.projects import ProjectRoot


def _blint_generator_class() -> type:
    """The BlintGenerator class, imported on first use.

    Importing blint pulls in the binary analysis machinery (lief and
    friends) and costs a large part of a second, and only binary BOM
    generation needs it, so a command that never produces a binary BOM
    skips that import. A caller that set ``BlintGenerator`` on this module
    (tests stub it there) wins over the import.
    """
    generator = globals().get("BlintGenerator")
    if generator is not None:
        return generator
    from xbom_lib.blint import BlintGenerator

    return BlintGenerator


def __getattr__(name: str):
    """Resolve ``BlintGenerator`` on first use instead of at import time."""
    if name == "BlintGenerator":
        return _blint_generator_class()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class ScanFailureError(RuntimeError):
    """A recoverable-by-default failure surfaced by ``--fail-on-error``.

    Issue #523 showed that unreadable reachability reports and swallowed
    exceptions silently downgrade a scan (missing warnings, degraded VDR).
    Paths that normally degrade keep their behaviour; when the option
    ``fail_on_error`` is set they raise this error instead so the scan aborts
    with a non-zero exit code.
    """


@dataclass(frozen=True)
class ProjectRootResult:
    """What one project root of a per-project scan produced.

    A multi-root type runs cdxgen once per root; this carries that root's
    outcome beside the merged :class:`BomResult`, so the scan can name the
    roots that were not assessed and why, instead of folding every root's
    fate into one type-wide line.

    :param root: the project directory the scan ran cdxgen in.
    :param safe_name: the root's token in file names (the BOM and slices
        stems).
    :param label: the root's path below the scan root with forward slashes
        (``the scan root`` for the root itself), as reasons name it.
    :param project_type: the type the root was scanned as; its files are
        named ``<project_type>-<safe_name>``.
    :param unit: the workspace repository the root belongs to, whose name
        sits one level above the type in the layout; None when the scan
        runs one repository or a plain tree.
    :param fixture: whether the repository holds the root as a test
        fixture; a fixture root is scanned only when the scan asks for
        fixtures, and the projects file marks it with the fixture scope.
    :param success: whether the root's BOM was written.
    :param bom_files: the documents written for this root.
    :param not_assessed: reasons this root's analysis did not run, prefixed
        with the root so the reason names what it is about.
    :param failure_reason: why no document was written.
    :param package_count: components the root's BOM carried, when it was
        written and readable; None when it was not written.
    """

    root: str
    safe_name: str
    label: str = ""
    project_type: str = ""
    unit: Optional[str] = None
    fixture: bool = False
    success: bool = False
    bom_files: List[str] = field(default_factory=list)
    not_assessed: List[str] = field(default_factory=list)
    failure_reason: Optional[str] = None
    package_count: Optional[int] = None
    #: Whether this is the run over the PHP files outside every project folder,
    #: and those files relative to ``root``. A scan directory read back knows
    #: the first and not the second.
    outside: bool = False
    outside_files: Tuple[str, ...] = ()
    build_state_candidates: List[str] = field(default_factory=list)


#: The build-state directories a project type's tools create at the project
#: root and no environment value moves out of the tree: gradle's ``build``,
#: SwiftPM's ``.swiftpm`` and dotnet's ``obj`` and ``bin``. cargo's
#: ``target``, gradle's ``.gradle`` and SwiftPM's ``.build`` are moved out
#: through the environment (:func:`xbom_lib.cdxgen.build_output_env`), so
#: a new one at a project root is not the scan's and is never removed.
_BUILD_STATE_BY_TYPE: Dict[str, Tuple[str, ...]] = {
    "java": ("build",),
    "gradle": ("build",),
    "kotlin": ("build",),
    "scala": ("build",),
    "groovy": ("build",),
    "android": ("build",),
    "swift": (".swiftpm",),
    "dotnet": ("obj", "bin"),
    "csharp": ("obj", "bin"),
    "netcore": ("obj", "bin"),
    "vb": ("obj", "bin"),
    "fsharp": ("obj", "bin"),
}

#: Types whose run reads every ecosystem a tree holds.
_ALL_ECOSYSTEM_TYPES = frozenset({"universal"})


def absent_build_state_dirs(root: str, project_type: str) -> List[str]:
    """The build-state directories the tools of ``project_type`` may create
    at ``root`` that do not exist there now, as absolute paths: the
    candidates the finisher removes when a run created them."""
    ptype = str(project_type or "").lower()
    if ptype in _ALL_ECOSYSTEM_TYPES:
        names = sorted({name for names in _BUILD_STATE_BY_TYPE.values() for name in names})
    else:
        names = list(_BUILD_STATE_BY_TYPE.get(ptype, ()))
    return [
        os.path.join(root, name) for name in names if not os.path.lexists(os.path.join(root, name))
    ]


@dataclass(frozen=True)
class BomResult:
    """What a BOM generation attempt actually produced.

    ``create_bom`` takes the path where a BOM is *requested*, but that is an
    instruction, not a promise: lifecycle analysis ignores it entirely and
    writes up to five differently named documents instead. When this returned
    a bare ``bool`` the caller could only learn "something was written
    somewhere" and had no choice but to assume the path it asked for was the
    path that got written, which it then had to disprove by stat'ing the
    filesystem. Report what was written instead.

    There is deliberately no ``__bool__``: callers must say whether they mean
    ``result.success`` or "did I get a document to work with", because those
    are different questions and conflating them is what caused #517.

    :param success: True when at least one BOM document was written.
    :param bom_files: Every document written, verified to exist.
    :param primary: The single BOM representing the project, when the run
        produced one. ``None`` for lifecycle runs, which produce per-stage
        documents rather than one project BOM, and for per-project runs,
        which produce one document per project root and read them together.
    :param extractor_failures: cdxgen exit status 5 messages, one per
        extractor that failed while the BOM was still written. Kept so a
        later stage can record the affected parts as not assessed instead of
        counting them as clean.
    :param not_assessed: reasons parts of the analysis did not run, such as
        an atom run that ATOM_TIMEOUT stopped. Reachability over an incomplete
        slice set is not a clean result, so these are kept for the scan
        instead of being logged and forgotten.
    :param adapter_results: the evidence adapter result of every language tool
        this run produced or read a report for, keyed by tool name. The
        enrichment stage merges their records into the evidence store.
    :param introspection_gate_missed: the documents cdxgen wrote with exit
        status 4 (an introspection score below its gate). The inventory
        stage logs their fidelity tier from the introspection records.
    :param failure_reason: why nothing was produced, for the manifest's
        inventory stage. Set when the generator failed; a cdxgen failure
        names the CDXGEN_TIMEOUT_MS budget that was in effect, because
        dep-scan sets that budget and a run stopped at it looks like any
        other failure from here.
    :param inventory_failure: why the source inventory failed although
        ``success`` is set: no source stage of a lifecycle run gave a usable
        document, or some projects of a per-project run gave none.
    :param review_not_assessed: why a requested blint binary review did not
        assess, kept so the scan records a failed review stage instead of a
        console warning nobody reads back.
    :param root_results: one entry per project root of a per-project run,
        in scan order; empty for every other run shape.
    """

    success: bool
    bom_files: List[str] = field(default_factory=list)
    primary: Optional[str] = None
    extractor_failures: List[str] = field(default_factory=list)
    not_assessed: List[str] = field(default_factory=list)
    adapter_results: Dict[str, AdapterResult] = field(default_factory=dict)
    introspection_gate_missed: List[str] = field(default_factory=list)
    failure_reason: Optional[str] = None
    review_not_assessed: List[str] = field(default_factory=list)
    root_results: List[ProjectRootResult] = field(default_factory=list)
    inventory_failure: Optional[str] = None


# cdxgen exit statuses that still deliver a usable BOM. 4 means the
# introspection score missed the gate (the BOM and both reports exist).
# 5 is not one of them: cdxgen only exits 5 when --fail-on-error was passed
# and an extractor failed; the failure is deferred until the BOM and reports
# are written (bin/cdxgen.js and lib/core/deferredExit.js, v13.8.0), but the
# user asked for the scan to stop, so depscan treats it as a failed BOM.
CDXGEN_PARTIAL_EXIT_CODES = (4,)
# One line per deferred extractor failure, as cdxgen 13.8.0 prints it:
# "fail-on-error: <detail> (tool: <tool>, exit <n>)." The closing summary
# line has no "(tool: ...)" part.
_EXTRACTOR_FAILURE_RE = re.compile(r"^fail-on-error: .* \(tool: [^)]*\)\.$")


def _extractor_failures(command_output: Optional[str]) -> List[str]:
    """The deferred extractor failures cdxgen printed for exit status 5.

    cdxgen writes one ``fail-on-error: <detail> (tool: <tool>, exit N).``
    line per failed extractor after the reports are written.
    """
    if not command_output:
        return []
    return [
        line.strip()
        for line in command_output.splitlines()
        if _EXTRACTOR_FAILURE_RE.match(line.strip())
    ]


# The line cdxgen prints when ATOM_TIMEOUT stopped atom (the dispatcher exits
# 124 and executeAtom in lib/inventory/atomUtils.js, v13.8.0, reports it). cdxgen
# itself goes on and exits 0 or 4, so this line in its output is the only
# signal that reaches dep-scan.
_ATOM_TIMEOUT_LINE_RE = re.compile(r"^WARN: atom did not finish within .+ and was stopped")
ATOM_TIMEOUT_REASON = (
    "atom did not finish within its timeout and was stopped; the reachability "
    "slices are missing or incomplete"
)


def _atom_not_assessed(bom_result) -> List[str]:
    """The reasons atom's slices must not be read as complete.

    A run that ATOM_TIMEOUT stopped leaves no slices or partial ones, which
    the reachability analyzers would otherwise count as zero reachable flows.
    One reason is returned however many atom runs timed out.
    """
    command_output = getattr(bom_result, "command_output", None) or ""
    for line in command_output.splitlines():
        if _ATOM_TIMEOUT_LINE_RE.match(line.strip()):
            return [ATOM_TIMEOUT_REASON]
    return []


# The line cdxgen prints when kosi gave it no report (lib/ecosystems/kosi.js),
# and what kosi itself says when its memory ran out, which cdxgen passes on
# only when it is verbose.
_KOSI_FAILURE_RE = re.compile(
    r"^CDX1909 The kosi analysis of .+ failed \((.+?)\), so its evidence"
)
_KOSI_MEMORY_RE = re.compile(
    r"^kosi: .*(?:memory exhaustion|heap size exceeded|OutOfMemoryError|Java heap space)"
)


def _kosi_failure(bom_result) -> Optional[str]:
    """How the kosi analysis that cdxgen ran ended when it gave no report,
    ``None`` when nothing says that it failed."""
    lines = [
        line.strip() for line in (getattr(bom_result, "command_output", None) or "").splitlines()
    ]
    failure = next((match[1] for match in map(_KOSI_FAILURE_RE.match, lines) if match), None)
    if failure is None:
        return None
    if any(map(_KOSI_MEMORY_RE.match, lines)):
        return f"the full kosi analysis ran out of memory ({failure})"
    return f"the full kosi analysis failed ({failure}), which a lack of memory can cause"


def _state_kosi_failure(
    adapter_results: Dict[str, AdapterResult], failure: Optional[str]
) -> List[str]:
    """Record a failed kosi analysis on the kosi result and return the reasons
    for the inventory stage.

    dep-scan runs kosi again when cdxgen left no report. That run reads the
    source without the libraries, so it does not stand in for the one that
    failed, while a second run that did resolve them does."""
    from analysis_lib.evidence import EvidenceCaveat

    result = adapter_results.get("kosi")
    if failure is None or result is None:
        return []
    if result.status == "completed":
        if not any("syntax-backend-no-resolution" in c.detail for c in result.caveats):
            return []
        failure = (
            f"{failure}; kosi ran again on the source alone, without a call graph and without "
            "the libraries, so a use of a package may be missed"
        )
        caveat = EvidenceCaveat(kind="coverage-gap", detail=failure)
        adapter_results["kosi"] = dataclass_replace(result, caveats=[caveat, *result.caveats])
    else:
        adapter_results["kosi"] = dataclass_replace(result, reason=f"{failure}; {result.reason}")
    return [failure]


def _document_stamp(path: str) -> Optional[Tuple[int, int]]:
    """The modification time and size of a document, ``None`` when it does
    not exist, to tell whether a run wrote it."""
    try:
        info = os.stat(path)
    except OSError:
        return None
    return info.st_mtime_ns, info.st_size


def _written_since(path: str, before: Optional[Tuple[int, int]]) -> Optional[str]:
    """The name of the document at ``path`` when it was written after
    ``before`` was taken, else ``None``."""
    stamp = _document_stamp(path)
    return os.path.basename(path) if stamp is not None and stamp != before else None


def _failed_document(written: Optional[str]) -> str:
    """What a failed cdxgen run left, as the end of a sentence."""
    if written:
        return f"so the document it wrote ({written}) may be invalid or incomplete"
    return "so no document was written"


def _cdxgen_failure_reason(bom_result, stage: str, written: Optional[str] = None) -> str:
    """Why a cdxgen run failed, for console and manifest. ``written`` names
    the document the run wrote before it failed; cdxgen does so when the
    document does not pass its own validation, for one.

    The exit status is named when the process exited on its own, and so is
    the CDXGEN_TIMEOUT_MS budget that was in effect: dep-scan itself sets it
    (30 minutes by default) and stops cdxgen at it, and a run stopped at the
    budget is indistinguishable from any other failure from here, so the
    text says what was in effect without claiming the cause.
    """
    return (
        f"cdxgen {_cdxgen_status(bom_result)} while generating the {stage} BOM, "
        f"{_failed_document(written)}. {_cdxgen_failure_hint()}"
    )


def _cdxgen_status(bom_result) -> str:
    """How a failed cdxgen run ended, as a phrase."""
    returncode = getattr(bom_result, "returncode", None)
    return f"exited with status {returncode}" if returncode is not None else "did not finish"


def _cdxgen_failure_hint() -> str:
    """The time budget in effect and where to see cdxgen's own output."""
    return f"{cdxgen_timeout_hint()}. Rerun with --debug to see cdxgen's output."


def _project_label(src_dir) -> str:
    """The short name the live display gives the project a tool runs for."""
    text = str(src_dir or "")
    return os.path.basename(os.path.abspath(text)) or text or "."


def _cdxgen_exit_verdict(bom_result, bom_file: str, stage: str) -> List[str]:
    """Interpret a finished cdxgen run from its exit status.

    Returns the extractor failures to remember; logs everything the status
    means. A status of 0 or 4 delivers a usable BOM. Status 5 (only returned
    under --fail-on-error) and any other status are reported as a failed
    generation, so the scan stops rather than continuing as if nothing was
    found.
    """
    returncode = getattr(bom_result, "returncode", None)
    if returncode in (None, 0):
        return []
    if returncode == 4:
        # The fidelity tier is logged at warning level from the introspection
        # record once cdxgen's adapter has read the report (BomResult's
        # introspection_gate_missed names the BOM), one line per BOM.
        LOG.debug(
            "cdxgen exited 4 for the %s BOM: the introspection score is below the gate.",
            stage,
        )
        return []
    if returncode == 5:
        failures = _extractor_failures(bom_result.command_output)
        for failure in failures:
            LOG.error(
                "cdxgen exited 5 for the %s BOM under --fail-on-error: an extractor failed. %s",
                stage,
                failure,
            )
        if not failures:
            LOG.error(
                "cdxgen exited 5 for the %s BOM under --fail-on-error: an extractor failed, but cdxgen did not name it.",
                stage,
            )
        return failures
    # Any other status is a failed generation. The caller logs it once, with
    # the reason from :func:`_cdxgen_failure_reason`: the scan's error line
    # for a single BOM, the stage's not-assessed line for a lifecycle stage.
    return []


def _has_bundled_cdxgen() -> bool:
    """Return True if we are inside a frozen bundle that ships cdxgen.

    Used by the BOM-engine picker to keep the SEA (standalone) binary from
    reaching out to a cdxgen container image when cdxgen is already bundled
    under ``local_bin/`` at the bundle root (``sys._MEIPASS``).
    """
    meipass = getattr(sys, "_MEIPASS", None)
    if not meipass:
        return False
    local_bin = xbom_resource_path(
        os.path.join(
            "local_bin",
            "cdxgen.exe" if sys.platform == "win32" else "cdxgen",
        )
    )
    return os.path.exists(local_bin)


def parse_bom_ref(bomstr, licenses=None):
    """
    Method to parse bom ref string into individual constituents

    :param bomstr: Bom ref string
    :param licenses: Licenses
    :return Dict containing group, name, and version for the package
    """
    if bomstr:
        bomstr = unquote_plus(bomstr)
    tmpl = bomstr.split("/")
    vendor = ""
    name_ver = []
    if len(tmpl) == 2:
        # Just name and version
        vendor = tmpl[0]
        name_ver = tmpl[1].split("@")
    elif len(tmpl) == 3:
        vendor = tmpl[1]
        name_ver = tmpl[-1].split("@")
    elif len(tmpl) > 3:
        vendor = tmpl[-2]
        name_ver = tmpl[-1].split("@")
    vendor = vendor.replace("pkg:", "")
    # If name starts with @ this will make sure the name still gets captured
    if len(name_ver) >= 2:
        name = name_ver[-2]
        version = name_ver[-1]
    else:
        name = name_ver[0]
        version = "*"
    if "?" in version:
        version = version.split("?")[0]
    if version.startswith("v"):
        version = version[1:]
    return {
        "vendor": vendor,
        "name": name,
        "version": version,
        "licenses": licenses,
    }


def get_licenses(ele):
    """
    Retrieve licenses from xml

    :param ele: An XML element
    :return A list of extracted licenses
    """
    license_list = []
    # Extract the XML namespace from the element tag so the parser is
    # version-agnostic. CycloneDX XML embeds the spec version in the namespace
    # URI (…/schema/bom/1.5 | 1.6 | 1.7 | 2.0). Hardcoding a single version
    # silently misses licenses on newer BOMs.
    namespace = ""
    if ele.tag.startswith("{"):
        namespace = ele.tag.split("}", 1)[0] + "}"
    for data in ele.findall(f"{namespace}licenses/{namespace}license/{namespace}id"):
        license_list.append(data.text)
    if not license_list:
        for data in ele.findall(f"{namespace}licenses/{namespace}license/{namespace}name"):
            if data is not None and data.text:
                ld_list = [data.text]
                if "http" in data.text:
                    ld_list = [
                        os.path.basename(data.text).replace(".txt", "").replace(".html", "")
                    ]
                elif "/" in data.text:
                    ld_list = [cleanup_license_string(data.text)]
                for ld in ld_list:
                    license_list.append(ld.strip().upper())
    return license_list


def get_package(component_ele, licenses):
    """
    Retrieve package from xml

    :param component_ele: The XML element representing a component.
    :param licenses: A list of licenses associated with the component.
    :return: A dictionary containing the package information
    """
    bom_ref = component_ele.attrib.get("bom-ref")
    pkg = {
        "licenses": licenses,
        "vendor": "",
        "name": "",
        "version": "",
        "scope": "",
    }
    if bom_ref and "/" in bom_ref:
        pkg = parse_bom_ref(bom_ref, licenses)
    for ele in component_ele.iter():
        if ele.tag.endswith("group") and ele.text:
            pkg["vendor"] = ele.text
        if ele.tag.endswith("name") and ele.text and not pkg["name"]:
            pkg["name"] = ele.text
        if ele.tag.endswith("version") and ele.text:
            version = ele.text
            if version.startswith("v"):
                version = version[1:]
            pkg["version"] = version
        if ele.tag.endswith("purl") and ele.text and not pkg.get("vendor"):
            purl = ele.text
            namespace = purl.split("/")[0].replace("pkg:", "")
            pkg["vendor"] = namespace
    return pkg


_SPEC_VERSION = re.compile(rb'"specVersion"\s*:\s*"([^"]*)"')


def bom_spec_version(path: str) -> Optional[str]:
    """The ``specVersion`` a JSON BOM names, or None when it names none or
    the file cannot be read. The start of the file is read first, where
    cdxgen and most writers put the field; the whole document only when
    the start does not name it."""
    try:
        with open(path, "rb") as handle:
            head = handle.read(65536)
    except OSError:
        return None
    match = _SPEC_VERSION.search(head)
    if match:
        return match.group(1).decode("utf-8", "replace")
    data = json_load(path, log=LOG)
    version = data.get("specVersion") if isinstance(data, dict) else None
    return str(version) if version else None


def bom_spec_version_error(path: str, origin: str = "") -> Optional[str]:
    """Why a BOM cannot be scanned for its CycloneDX version, or None.

    dep-scan v7 reads CycloneDX 1.x BOMs and writes its VDR at 1.7; a 2.0
    BOM would be relabelled 1.7 while its 2.0 fields stayed, a document
    that fails its own schema, so it is refused with the tool that
    converts it named. ``origin`` names the option the path came from."""
    version = bom_spec_version(path)
    if not version or version.split(".")[0] == "1":
        return None
    return (
        f"The BOM file `{path}`{origin} is CycloneDX {version}. dep-scan reads "
        "CycloneDX 1.x BOMs only; convert it to CycloneDX 1.7 with cdx-convert "
        "and scan the converted file."
    )


def get_pkg_list_json(jsonfile):
    """
    Method to extract packages from a bom json file

    :param jsonfile: Path to a bom json file.
    return List of dicts representing extracted packages. Empty when the
    file is missing, unreadable or contains no components.
    """
    pkgs = []
    if bom_data := json_load(jsonfile, log=LOG):
        if bom_data.get("components"):
            for comp in bom_data.get("components", []):
                licenses, vendor, url = get_license_vendor_url(comp)
                pkgs.append({**comp, "vendor": vendor, "licenses": licenses, "url": url})
    return pkgs


def get_license_vendor_url(comp):
    licenses = []
    vendor = comp.get("group") or ""
    if comp.get("licenses"):
        for lic in comp.get("licenses"):
            license_obj = lic
            if lic.get("license"):
                license_obj = lic.get("license")
            if license_obj.get("id"):
                licenses.append(license_obj.get("id"))
            elif license_obj.get("name"):
                licenses.append(cleanup_license_string(license_obj.get("name")))
    url = ""
    for aref in comp.get("externalReferences", []):
        if aref.get("type") in (
            "vcs",
            "issue-tracker",
            "website",
            "bom",
            "source-distribution",
            "distribution",
            "distribution-intake",
            "build-system",
            "model-card",
            "evidence",
            "formulation",
        ):
            url = aref.get("url", "")
            break
    return licenses, vendor, url


def get_pkg_list(xmlfile):
    """Method to parse the bom xml file and convert into packages list

    :param xmlfile: BOM xml file to parse
    :return list of package dict
    """
    if xmlfile.endswith(".json"):
        return get_pkg_list_json(xmlfile)
    pkgs = []
    try:
        et = parse(xmlfile)
        root = et.getroot()
        if root is None:
            return pkgs
        for child in root:
            if child.tag.endswith("components"):
                for ele in child.iter():
                    if ele.tag.endswith("component"):
                        licenses = get_licenses(ele)
                        pkgs.append(get_package(ele, licenses))
    except Exception as pe:
        LOG.debug("Unable to parse %s %s", xmlfile, pe)
        LOG.warning("The BOM %s could not be parsed, so its packages were not loaded.", xmlfile)
    return pkgs


def get_pkg_by_type(pkg_list, pkg_type):
    """Method to filter packages based on package type

    :param pkg_list: List of packages
    :param pkg_type: Package type to filter
    :return List of packages matching pkg_type
    """
    if not pkg_list:
        return []
    return [pkg for pkg in pkg_list if pkg.get("purl", "").startswith("pkg:" + pkg_type)]


def _local_cdxgen_found(logger=None) -> bool:
    """Whether a local cdxgen command exists to run.

    True when ``CDXGEN_CMD`` names a command (the user chose it, so it is
    run as given) or when :func:`find_cdxgen_cmd` finds cdxgen on ``PATH``,
    bundled with the standalone packages or installed beside dep-scan. The
    version the command reports is never checked: whatever cdxgen is found
    is used. When none is found, the error names the command that installs
    one. The container and server generators never call this: their cdxgen
    runs in the image or elsewhere.
    """
    if os.getenv("CDXGEN_CMD", "").strip():
        return True
    if find_cdxgen_cmd(logger=logger) or find_cdxgen_cmd(False, logger=logger):
        return True
    LOG.error(
        "No cdxgen command was found. Install it with `%s` and, if needed, point "
        "CDXGEN_CMD at it.",
        cdxgen_install_hint(),
    )
    return False


def _local_cdxgen_preferred() -> bool:
    """Whether ``--bom-engine auto`` should run a local cdxgen before the image.

    True when ``CDXGEN_CMD`` is set (the user named the command, so it is
    used) or when dep-scan can find a cdxgen command, whatever version it
    reports. Without a local cdxgen the container image stays the fallback.
    """
    if os.getenv("CDXGEN_CMD", "").strip():
        return True
    return bool(find_cdxgen_cmd() or find_cdxgen_cmd(False))


def create_bom(bom_file, src_dir=".", options=None) -> BomResult:
    """
    Method to create BOM file by executing cdxgen command

    :param bom_file: Path where the BOM is requested to be written. Honoured by
        the cdxgen and blint paths; lifecycle analysis ignores it and writes
        per-stage documents instead, so always read the paths back from the
        returned :class:`BomResult` rather than assuming this one exists.
    :param src_dir: Source directory
    :param options: Additional options for generating the BOM file.
    :returns: A :class:`BomResult` describing the documents written. Falsy when
        nothing was produced.
    """
    if not options:
        options = {}
    # Get the various options and filenames
    lifecycles = options.get("lifecycles") or []
    project_type_list = options.get("project_type") or []
    bom_engine = options.get("bom_engine", "")
    lifecycle_analysis_mode = options.get("lifecycle_analysis_mode", False)
    # The blint BOM path is for targets that are binaries: a binary or apk
    # project type, an explicitly chosen blint engine, or the post-build
    # stage of a lifecycle run. The binary-analysis technique alone (the
    # binary check on a source scan) must not take it: replacing the cdxgen
    # inventory with a blint-written one loses every source component and
    # with them the vulnerability findings, so on a source scan the check
    # runs blint's security review beside the cdxgen BOM instead
    # (:func:`_run_blint_review`).
    blint_bom = (
        bom_engine == "BlintGenerator"
        or "post-build" in lifecycles
        or any([t in ("binary", "apk") for t in project_type_list])
    )
    if blint_bom:
        targets = blint_targets(src_dir, options)
        if not targets:
            return BomResult(
                success=False,
                failure_reason=(
                    "every path below the scan path matches an --exclude pattern, "
                    "so blint had nothing to inventory"
                ),
            )
        blint_ok = create_blint_bom(bom_file, src_dir, options=options, targets=targets)
        if not blint_ok:
            return BomResult(
                success=False,
                failure_reason=(
                    "blint did not write the BOM. Rerun with --debug to see blint's output"
                ),
            )
        review_not_assessed = (
            _run_blint_review(bom_file, src_dir, options)
            if blint_ok and blint_reviews_requested(options)
            else []
        )
        # An offline run that asked for blintdb but could not use it without
        # a download says so on the inventory record, not only in the log.
        from xbom_lib.blint import blintdb_offline_reason

        blintdb_reason = blintdb_offline_reason(options)
        return BomResult(
            success=blint_ok,
            bom_files=[bom_file] if blint_ok else [],
            primary=bom_file if blint_ok else None,
            not_assessed=[blintdb_reason] if blintdb_reason else [],
            review_not_assessed=review_not_assessed,
        )
    cdxgen_server = options.get("cdxgen_server")
    cdxgen_lib = CdxgenGenerator

    # Should we call cdxgen server
    if cdxgen_server or bom_engine == "CdxgenServerGenerator":
        if not cdxgen_server:
            # The inventory stage logs this reason as its error line.
            return BomResult(
                success=False,
                failure_reason=(
                    "the CdxgenServerGenerator engine needs --cdxgen-server; pass it, or use "
                    "--bom-engine auto or --bom-engine CdxgenGenerator"
                ),
            )
        cdxgen_lib = CdxgenServerGenerator
    else:
        # Prefer the new image based generators if docker command is available in auto mode
        if bom_engine == "CdxgenImageBasedGenerator":
            cdxgen_lib = CdxgenImageBasedGenerator
        elif bom_engine == "auto":
            # Prefer local CLI while scanning container images
            if any(
                [t in ("docker", "podman", "oci", "os", "hardware") for t in project_type_list]
            ):
                cdxgen_lib = CdxgenGenerator
                if lifecycle_analysis_mode:
                    # The lifecycle stages run cdxgen with build and pre-build
                    # lifecycles against a source tree, which an image or a
                    # live OS is not, so these types get a single BOM.
                    LOG.warning(
                        "Lifecycle analysis is not supported for container, OS and "
                        "hardware project types; generating a single BOM instead."
                    )
                    lifecycle_analysis_mode = False
            elif _has_bundled_cdxgen():
                # Inside a PyInstaller `--onefile` bundle we ship cdxgen under
                # local_bin/. Use it instead of pulling a cdxgen container
                # image: the whole point of the SEA binary is to work with no
                # Node.js, no Docker and no network pull for BOM generation.
                cdxgen_lib = CdxgenGenerator
            elif _local_cdxgen_preferred():
                # A cdxgen the user named, or one found on this machine,
                # runs before the container image: the image pulls a large
                # layer and ignores the local setup.
                cdxgen_lib = CdxgenGenerator
            elif shutil.which(os.getenv("DOCKER_CMD", "docker")) and sys.platform != "win32":
                cdxgen_lib = CdxgenImageBasedGenerator
    # We now have the cdxgen library to use. A local cdxgen CLI must exist
    # before the first run, whatever version it is; the container image and
    # the cdxgen server bring their own.
    if cdxgen_lib is CdxgenGenerator and not _local_cdxgen_found(logger=LOG):
        return BomResult(
            success=False,
            failure_reason=(
                f"no local cdxgen command was found; install it with "
                f"`{cdxgen_install_hint()}` or set CDXGEN_CMD"
            ),
        )
    # A technique the binary check appended narrows cdxgen's inventory to
    # file-level components (no manifest parsing), which is the opposite of
    # what the check wants on a source scan: the review runs beside the full
    # inventory instead. The user's own --technique values pass through
    # untouched; only the check-appended ones are kept out.
    check_appended = options.get("check_appended_techniques") or []
    generator_options = options
    if check_appended:
        kept = [t for t in (options.get("techniques") or []) if t not in check_appended]
        generator_options = {**options, "techniques": kept or None}
    # For lifecycle analysis, we need to generate multiple BOM files
    if lifecycle_analysis_mode:
        result = create_lifecycle_boms(cdxgen_lib, src_dir, generator_options)
        if (
            result.success
            and blint_reviews_requested(options)
            and not options.get("skip_blint_review")
        ):
            # The binary check's review runs beside the lifecycle documents
            # exactly as it does beside the single BOM below: a scan that
            # asked for it reads its hardening findings from the reports
            # this run wrote, not from nothing.
            review_not_assessed = _run_blint_review(result.primary or bom_file, src_dir, options)
            return dataclass_replace(result, review_not_assessed=review_not_assessed)
        return result
    # Invoke the cdxgen library directly
    # The cdxgen run is one tool run; the language tools and the blint
    # review after it announce their own.
    stamp = _document_stamp(bom_file)
    with tool_activity("cdxgen", _project_label(src_dir)):
        bom_result = cdxgen_lib(
            src_dir, bom_file, logger=LOG, options=generator_options
        ).generate()
    extractor_failures: List[str] = []
    not_assessed: List[str] = []
    if bom_result.success:
        extractor_failures = _cdxgen_exit_verdict(bom_result, bom_file, "project")
        not_assessed = _atom_not_assessed(bom_result)
        for reason in not_assessed:
            LOG.warning("Not assessed (project BOM): %s", reason)
    # Exit status 4 still delivers the BOM; any other failure, 5 included,
    # leaves nothing the user asked to scan.
    partial_ok = getattr(bom_result, "returncode", None) in (
        None,
        0,
        *CDXGEN_PARTIAL_EXIT_CODES,
    )
    if not bom_result.success or not partial_ok:
        # The inventory stage logs this reason as the scan's one error
        # line for the failed BOM.
        reason = _cdxgen_failure_reason(bom_result, "project", _written_since(bom_file, stamp))
        LOG.debug(bom_result.command_output)
        return BomResult(success=False, failure_reason=reason)
    # cdxgen can report success without writing anything, so the requested
    # path only counts once it is on disk.
    if not os.path.exists(bom_file):
        LOG.debug("cdxgen reported success but `%s` was not written.", bom_file)
        return BomResult(
            success=False,
            failure_reason=(
                f"cdxgen reported success but the project BOM was not written "
                f"at {os.path.basename(bom_file)}"
            ),
        )
    # Each language tool whose project types select it runs (or reads the
    # report cdxgen persisted) and hands its raw report to its evidence
    # adapter. No converted reachables slice is written: the enrichment
    # stage merges the adapter results into the evidence store. The
    # adapters join a record's purls to packages through the BOM's
    # evinse evidence (the occurrence entries with their purls), so the
    # index of that evidence is built here, from this run's own BOM.
    adapter_results: Dict[str, AdapterResult] = {}
    evinse_index = _evinse_index_for_bom(
        bom_file, source_root=src_dir, scan_root=options.get("scan_root")
    )
    for name, runner in _reachability_runners().items():
        result = runner(bom_file, src_dir, options=options, evinse_index=evinse_index)
        if result is not None:
            adapter_results[name] = result
    for reason in _state_kosi_failure(adapter_results, _kosi_failure(bom_result)):
        LOG.warning("Not assessed (project BOM): %s", reason)
        not_assessed.append(reason)
    # The binary check on a source scan: blint reviews the binaries the
    # tree holds beside the cdxgen inventory, and the review's findings
    # reach the evidence store from its reports.
    review_not_assessed = (
        _run_blint_review(bom_file, src_dir, options)
        if blint_reviews_requested(options) and not options.get("skip_blint_review")
        else []
    )
    return BomResult(
        success=True,
        bom_files=[bom_file],
        primary=bom_file,
        extractor_failures=extractor_failures,
        not_assessed=not_assessed,
        adapter_results=adapter_results,
        introspection_gate_missed=(
            [bom_file] if getattr(bom_result, "returncode", None) == 4 else []
        ),
        review_not_assessed=review_not_assessed,
    )


def _root_label(root: str, src_dir: str) -> str:
    """How a project root is named in reasons and console lines: its path
    below the scan root, or ``the scan root`` for the root itself."""
    rel = os.path.relpath(os.path.abspath(root), os.path.abspath(src_dir))
    if rel == ".":
        return "the scan root"
    return rel.replace(os.sep, "/")


def _go_components(bom_files: Iterable[str]) -> Set[str]:
    """The comparable purls of the Go components in the documents of a root."""
    from analysis_lib.packages import bom_components
    from analysis_lib.purls import comparable_purl

    purls = set()
    for path in bom_files:
        for component in bom_components(json_load(path, log=LOG) if os.path.isfile(path) else {}):
            purl = comparable_purl(component.get("purl") or "")
            if purl.startswith("pkg:golang/"):
                purls.add(purl)
    return purls


def _merge_root_adapter_results(
    per_root: List[Tuple[ProjectRootResult, Dict[str, AdapterResult]]],
) -> Dict[str, AdapterResult]:
    """One adapter result per producer from the per-root results.

    A root that completed contributes its records; a root that did not
    contribute a record-skipped caveat naming the root and the reason, so
    the loss is counted rather than silent. The merged status is completed
    when at least one root completed for that producer, else the first
    failure's reason. The module lists of the golem reports keep the BOM
    documents of their root, so a module is only missed in the project that
    declares it.

    The modules of a root golem could not analyze are named in
    ``reach_gaps``: the report of another root says nothing about their use
    there.
    """
    from analysis_lib.evidence import EvidenceCaveat

    merged: Dict[str, AdapterResult] = {}
    producers = sorted({name for _root, results in per_root for name in results})
    for name in producers:
        records = []
        caveats = []
        go_builds = []
        call_graphs = []
        reach_gaps: Dict[str, str] = {}
        completed = 0
        refusals: List[Tuple[ProjectRootResult, AdapterResult]] = []
        for root_result, results in per_root:
            result = results.get(name)
            if result is None:
                continue
            if result.status == "completed":
                completed += 1
                records.extend(result.records)
                caveats.extend(c for c in result.caveats if c not in caveats)
                call_graphs.extend(result.call_graphs)
                for purl, reason in result.reach_gaps.items():
                    reach_gaps.setdefault(purl, reason)
                go_builds.extend(
                    dataclass_replace(build, bom_files=tuple(root_result.bom_files))
                    for build in result.go_builds
                )
            else:
                refusals.append((root_result, result))
        if refusals and not completed:
            merged[name] = not_assessed(
                "; ".join(
                    f"project {root_result.label}: {result.reason}"
                    for root_result, result in refusals
                )
            )
            continue
        for root_result, result in refusals:
            caveats.append(
                EvidenceCaveat(
                    kind="record-skipped",
                    detail=(
                        f"the {name} evidence of the project {root_result.label} was not "
                        f"assessed and holds no records: {result.reason}"
                    ),
                )
            )
            if name == "golem":
                reason = f"golem did not analyze the project {root_result.label}"
                for purl in _go_components(root_result.bom_files):
                    reach_gaps.setdefault(purl, reason)
        merged[name] = AdapterResult(
            status="completed",
            records=records,
            caveats=caveats,
            go_builds=go_builds,
            call_graphs=call_graphs,
            reach_gaps=reach_gaps,
        )
    return merged


def create_boms_per_root(
    src_dir: str,
    roots: List["ProjectRoot"],
    bom_dir: str,
    options: Dict,
) -> BomResult:
    """Run cdxgen once per project root of one type and read the per-root
    BOMs together.

    Each root runs from its own directory with ``--no-recurse`` (one project
    per run: a recursive run would walk the whole tree again and aggregate
    the other projects into this root's BOM), its slices files and
    introspection report named after the root, and its own
    ``CDXGEN_TIMEOUT_MS`` budget. A root of a workspace carries the
    repository it belongs to on its documents' paths
    (``boms/<unit>/<type>/<token>/`` and the rest). A root whose run failed
    is recorded with the reason and the scan goes on to the next root, so
    one slow or broken project no longer stops the whole type; under
    ``--fail-on-error`` a failed root stops the scan the way a failed single
    BOM does.

    The language tools run per root inside :func:`create_bom`, against that
    root's BOM, and their adapter results are merged here: completed roots
    contribute their records, failed roots contribute a counted skip.
    """
    project_type_list = options.get("project_type") or []
    project_type = project_type_list[0] if project_type_list else "project"
    per_root: List[Tuple[ProjectRootResult, Dict[str, AdapterResult]]] = []
    all_bom_files: List[str] = []
    all_not_assessed: List[str] = []
    all_gate_missed: List[str] = []
    all_extractor_failures: List[str] = []
    any_success = False
    fail_on_error = bool(options.get("fail_on_error"))

    def clear_stale_documents():
        # A stale document of an earlier run must not survive into this one:
        # the loaders read the reports directory's BOMs and slices files, and
        # a file left over from a previous scan of the same directory (the
        # type's single-project BOM and slices, or the files of a root this
        # tree no longer holds) would be read back as this run's output. The
        # type's names are cleared once, before the first root runs, at the
        # top of the reports directory and inside every unit directory of
        # the layout.
        escaped = glob.escape(bom_dir)
        patterns = [
            f"sbom-{stage}{project_type}{tail}"
            for stage in ("", "prebuild-", "build-", "postbuild-", "container-", "operations-")
            for tail in (".cdx.json", "-*.cdx.json")
        ]
        patterns += [
            f"{project_type}-*.slices.json",
            # atom's numbered parts and crypto records beside a slices file.
            f"{project_type}-*.slices[_-][0-9]*.json",
            f"{project_type}-*.slices.crypto.json",
            f"{project_type}-openapi.json",
            f"{project_type}-*-openapi.json",
        ]
        search_dirs = [escaped]
        from depscan.lib.scan_directory import BOMS_DIR

        units_dir = os.path.join(bom_dir, BOMS_DIR)
        if os.path.isdir(units_dir):
            search_dirs.extend(
                glob.escape(os.path.join(units_dir, name)) for name in os.listdir(units_dir)
            )
        for search_dir in search_dirs:
            for pattern in patterns:
                for stale in glob.glob(os.path.join(search_dir, pattern)):
                    for document in (stale, f"{stale}.introspection.json"):
                        try:
                            os.remove(document)
                        except FileNotFoundError:
                            pass
                        except OSError as e:
                            LOG.debug("Could not remove the stale document %s: %s", document, e)
        for stale_dir in glob.glob(
            os.path.join(escaped, ANALYSIS_DIR_STR, "*", f"{project_type}-*")
        ):
            if os.path.isdir(stale_dir):
                shutil.rmtree(stale_dir, ignore_errors=True)

    def run_one_root(
        pair: "ProjectRoot",
    ) -> Tuple[Tuple[ProjectRootResult, Dict[str, AdapterResult]], BomResult]:
        root, safe_name, unit = pair.root, pair.token, pair.unit
        outside_files = tuple(getattr(pair, "outside_files", ()) or ())
        label = safe_name if outside_files else _root_label(root, src_dir)
        try:
            if outside_files:
                from depscan.lib.projects import OUTSIDE_PROJECTS

                if options.get("cdxgen_server") or options.get("bom_engine") == (
                    "CdxgenServerGenerator"
                ):
                    raise RuntimeError("a cdxgen server cannot read a copy of the files")
                unreadable = []
                # A copy of just these files, so that no pattern has to name the
                # project folders: cdxgen and atom would skip every folder that
                # shares a name with one.
                with tempfile.TemporaryDirectory(prefix="depscan-outside-") as scratch:
                    run_dir = os.path.join(os.path.realpath(scratch), OUTSIDE_PROJECTS)
                    for relative in outside_files:
                        target = os.path.join(run_dir, *relative.split("/"))
                        os.makedirs(os.path.dirname(target), exist_ok=True)
                        try:
                            shutil.copyfile(os.path.join(root, *relative.split("/")), target)
                        except OSError as e:
                            LOG.debug("Could not copy %s: %s", relative, e)
                            unreadable.append(relative)
                    if len(unreadable) == len(outside_files):
                        raise RuntimeError("none of the files could be read")
                    outcome, result = _run_root(
                        root,
                        safe_name,
                        label,
                        unit,
                        False,
                        run_dir=run_dir,
                        outside_files=outside_files,
                    )
                if unreadable:
                    outcome[0].not_assessed.append(
                        f"project {label}: {len(unreadable)} of {len(outside_files)} files "
                        "could not be read and were left out"
                    )
                return outcome, result
            return _run_root(
                root,
                safe_name,
                label,
                unit,
                pair.fixture,
                recursive=bool(getattr(pair, "recursive", False)),
                excludes=tuple(getattr(pair, "excludes", ()) or ()),
                libraries=tuple(getattr(pair, "libraries", ()) or ()),
            )
        except Exception as e:  # noqa: BLE001 - one project's crash is that project's failure
            if isinstance(e, ScanFailureError) and not outside_files:
                raise
            LOG.debug("The project %s failed", label, exc_info=True)
            reason = f"the BOM step for the project '{label}' failed: {type(e).__name__}: {e}"
            failed = ProjectRootResult(
                root=root,
                safe_name=safe_name,
                label=label,
                project_type=project_type,
                unit=unit,
                fixture=pair.fixture,
                success=False,
                not_assessed=[f"project {label}: {reason}"],
                failure_reason=reason,
                outside=bool(outside_files),
                outside_files=outside_files,
            )
            return (failed, {}), BomResult(success=False, failure_reason=reason)

    def _run_root(
        root: str,
        safe_name: str,
        label: str,
        unit: Optional[str],
        fixture: bool,
        recursive: bool = False,
        excludes: Tuple[str, ...] = (),
        libraries: Tuple[str, ...] = (),
        run_dir: Optional[str] = None,
        outside_files: Tuple[str, ...] = (),
    ):
        from depscan.lib.scan_directory import BOMS_DIR

        # The layout gives the run its own directories: the BOM and its
        # introspection report under boms/<type>/<token>/ (a workspace scan
        # under boms/<unit>/<type>/<token>/), the slices files and the
        # OpenAPI document under slices/<type>/<token>/, the raw reports of
        # the run's own tool starts under analysis/<producer>/<type>/<token>/.
        bom_parts = [bom_dir, BOMS_DIR]
        if unit:
            bom_parts.append(unit)
        bom_parts += [project_type, safe_name, f"sbom-{project_type}-{safe_name}.cdx.json"]
        bom_file = os.path.join(*bom_parts)
        os.makedirs(os.path.dirname(bom_file), exist_ok=True)
        slices_prefix = f"{project_type}-{safe_name}"
        root_options = {
            **options,
            "project_type": project_type_list,
            "bom_file": bom_file,
            # One project per run, and directories that cannot collide with
            # another root's. The run is the invocation matrix's shape,
            # whose document is this project's own BOM: the calling scan's
            # lifecycle stages are not repeated per root. A workspace unit
            # scanned for a type with no marker table is walked whole, with
            # the excludes that keep its fixtures, ignored paths and nested
            # units out of the walk.
            "no_recurse": not recursive,
            "cdxgen_excludes": list(excludes),
            "composer_libraries": list(libraries),
            # The records' paths are spelled from the scanned tree, not from
            # the project directory the tools ran in.
            "scan_root": os.path.abspath(src_dir),
            "slices_prefix": slices_prefix,
            "analysis_subdir": slices_prefix,
            "slices_dir": slices_output_dir(bom_dir, project_type, safe_name, unit),
            "project_token": safe_name,
            "project_unit": unit,
            "side_files_dir": analysis_producer_dir(
                bom_dir, "atom", project_type, safe_name, unit
            ),
            "lifecycle_analysis_mode": False,
            "lifecycles": [],
            **(
                {}
                if options.get("reachability_analyzer") == "off"
                # atom runs in a deep scan only, as in the build stage of a
                # scan of one project.
                else {"deep": True, "profile": "research"}
            ),
            # blint reviews the binaries of the whole tree once, after the
            # projects ran, not once per project into one directory.
            "skip_blint_review": True,
        }
        for key in (
            "prebuild_bom_file",
            "build_bom_file",
            "postbuild_bom_file",
            "container_bom_file",
            "operations_bom_file",
        ):
            root_options.pop(key, None)
        for stale in (bom_file, f"{bom_file}.introspection.json"):
            try:
                os.remove(stale)
            except FileNotFoundError:
                pass
            except OSError as e:
                LOG.debug("Could not remove the stale document %s: %s", stale, e)
        run_slices_dir = root_options.get("slices_dir")
        if run_slices_dir:
            remove_stale_slices(project_type, str(run_slices_dir), logger=LOG)
        remove_stale_slices(project_type, bom_dir, logger=LOG, layout=False)
        build_state_candidates = (
            []
            if run_dir or options.get("install_deps")
            else absent_build_state_dirs(root, project_type)
        )
        result = create_bom(bom_file, run_dir or root, options=root_options)
        if run_dir:
            # The copy has no manifest, so what cdxgen says about the fidelity
            # of its dependencies is not a gap. A stopped atom run still is.
            result = dataclass_replace(result, introspection_gate_missed=[])
        not_assessed = [f"project {label}: {reason}" for reason in result.not_assessed]
        package_count = None
        # A run that reports success but wrote no document is not a success:
        # nothing downstream could read it.
        root_success = bool(result.success and result.bom_files)
        failure_reason = (
            None
            if root_success
            else (result.failure_reason or f"the BOM for the project '{label}' was not created")
        )
        if root_success:
            package_count = len(get_pkg_list_json(result.bom_files[0]))
            # A failed dependency resolve or a stopped atom run is this
            # root's own coverage gap, named for this root.
            for document in [] if run_dir else result.bom_files:
                introspection = f"{document}.introspection.json"
                if os.path.isfile(introspection):
                    for gap in _introspection_coverage_gaps(introspection):
                        not_assessed.append(f"project {label}: {gap}")
        else:
            not_assessed.append(f"project {label}: {failure_reason}")
        root_result = ProjectRootResult(
            root=root,
            safe_name=safe_name,
            label=label,
            project_type=project_type,
            unit=unit,
            fixture=fixture,
            success=root_success,
            bom_files=list(result.bom_files),
            not_assessed=not_assessed,
            failure_reason=failure_reason,
            package_count=package_count,
            build_state_candidates=build_state_candidates,
            outside=bool(run_dir),
            outside_files=outside_files,
        )
        return (root_result, dict(result.adapter_results or {})), result

    def project_workers() -> int:
        """How many projects one type runs at once, from the environment.

        The default is one, the sequential order every earlier scan ran in;
        a larger value runs that many projects' cdxgen processes together.
        The per-root names keep every run's outputs apart, so the runs
        cannot write over each other.
        """
        raw = os.getenv("DEPSCAN_PROJECT_WORKERS", "")
        try:
            value = int(raw) if raw.strip() else 1
        except ValueError:
            LOG.warning("Ignoring DEPSCAN_PROJECT_WORKERS=%r; it is not a number.", raw)
            return 1
        return max(1, value)

    workers = min(project_workers(), len(roots))
    if workers > 1:
        from concurrent.futures import ThreadPoolExecutor

        clear_stale_documents()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            outcomes = list(pool.map(run_one_root, roots))
    else:
        clear_stale_documents()
        outcomes = [run_one_root(pair) for pair in roots]
    for outcome, result in outcomes:
        root_result, adapter_results = outcome
        if root_result.success:
            # The run over the files outside every project lists no packages.
            any_success = any_success or not root_result.outside
            all_bom_files.extend(root_result.bom_files)
        else:
            # The run over the files outside every project lists no packages. Its
            # failure is a stated gap and never stops the scan.
            if fail_on_error and not root_result.outside:
                raise ScanFailureError(
                    f"{root_result.failure_reason} --fail-on-error is set; aborting the scan."
                )
        per_root.append((root_result, adapter_results))
        all_not_assessed.extend(root_result.not_assessed)
        all_gate_missed.extend(getattr(result, "introspection_gate_missed", None) or [])
        all_extractor_failures.extend(getattr(result, "extractor_failures", None) or [])
    # The binary check reviews the whole tree once: the binaries a monorepo
    # holds are not one project's.
    review_not_assessed: List[str] = []
    if any_success and blint_reviews_requested(options):
        unit_paths = options.get("unit_paths") or {}
        units = sorted({r.unit for r, _ in per_root if r.unit and r.unit in unit_paths})
        if units:
            # A workspace reviews each unit's tree on its own, so the review
            # never reads a directory no unit covers and its reports name
            # the repository they belong to.
            for unit in units:
                review_not_assessed.extend(
                    _run_blint_review(
                        os.path.join(bom_dir, "binaries"),
                        unit_paths[unit],
                        {**options, "project_unit": unit, "project_token": None},
                    )
                )
        else:
            review_not_assessed = _run_blint_review(
                os.path.join(bom_dir, "binaries"), src_dir, options
            )
    failure_reason = None
    if not any_success:
        failure_reason = f"no project of the type '{project_type}' produced a BOM: " + "; ".join(
            f"{root_result.label} ({root_result.failure_reason})"
            for root_result, _results in per_root
        )
    merged_results = _merge_root_adapter_results(per_root)
    _log_restore_gaps(merged_results.get("dosai"))
    return BomResult(
        success=any_success,
        bom_files=all_bom_files,
        primary=None,
        extractor_failures=all_extractor_failures,
        not_assessed=all_not_assessed,
        adapter_results=merged_results,
        introspection_gate_missed=all_gate_missed,
        failure_reason=failure_reason,
        inventory_failure=_failed_projects(root_result for root_result, _results in per_root),
        review_not_assessed=review_not_assessed,
        root_results=[root_result for root_result, _results in per_root],
    )


def _failed_projects(root_results: Iterable[ProjectRootResult]) -> Optional[str]:
    """How many projects of a per-project run gave no BOM, or ``None`` when
    every one did. The run over the files outside every project lists no
    packages and does not count."""
    projects = [result for result in root_results if not result.outside]
    failed = [result.label for result in projects if not result.success]
    if not failed:
        return None
    named = ", ".join(failed[:3]) + (f" and {len(failed) - 3} more" if len(failed) > 3 else "")
    return f"{len(failed)} of {len(projects)} projects produced no BOM ({named})"


def create_tree_inventory_boms(
    trees: List["ProjectRoot"], bom_dir: str, options: Dict[str, Any]
) -> Tuple[Dict[Optional[str], str], List[str]]:
    """Write the document that lists the packages of each tree of a
    per-project scan, ``sbom-<type>.cdx.json`` as a single run would name it,
    at the top of the scan directory or in the repository's directory.

    The projects' own runs read the code, so these read none. They add to
    what the projects give: a run that fails leaves no document and is
    returned as a gap, and never fails the scan.

    :return: the documents written, by repository (None outside a workspace),
        and the gaps.
    """
    from depscan.lib.projects import TREE_INVENTORIES
    from depscan.lib.scan_directory import BOMS_DIR

    project_type = (options.get("project_type") or ["project"])[0]
    missed_example = TREE_INVENTORIES[project_type].missed_example
    documents: Dict[Optional[str], str] = {}
    gaps: List[str] = []
    uses_server = bool(options.get("cdxgen_server")) or (
        options.get("bom_engine") == "CdxgenServerGenerator"
    )
    for tree in trees:
        directory = os.path.join(bom_dir, BOMS_DIR, tree.unit) if tree.unit else bom_dir
        bom_file = os.path.join(directory, f"sbom-{project_type}.cdx.json")
        tree_options = {
            **options,
            "bom_file": bom_file,
            "no_recurse": False,
            "cdxgen_excludes": list(tree.excludes),
            "composer_libraries": list(tree.libraries),
            "project_unit": tree.unit,
            "reachability_analyzer": "off",
            "profile": "generic",
            "slices": False,
            "deep": False,
            "install_deps": False,
            "lifecycle_analysis_mode": False,
            "lifecycles": [],
            "skip_blint_review": True,
        }
        for key in (
            "prebuild_bom_file",
            "build_bom_file",
            "postbuild_bom_file",
            "container_bom_file",
            "operations_bom_file",
        ):
            tree_options.pop(key, None)
        try:
            if uses_server and tree.excludes:
                raise RuntimeError("a cdxgen server is not told which folders to leave out")
            os.makedirs(directory, exist_ok=True)
            result = create_bom(bom_file, tree.root, options=tree_options)
            why = None if result.success and result.bom_files else result.failure_reason
        except Exception as e:  # noqa: BLE001 - the projects' documents stand
            LOG.debug("The inventory of %s failed", tree.root, exc_info=True)
            why = f"{type(e).__name__}: {e}"
            result = BomResult(success=False)
        if result.success and result.bom_files:
            documents[tree.unit] = result.bom_files[0]
            continue
        # A part written document would be read back with the scan directory.
        for stale in (bom_file, f"{bom_file}.introspection.json"):
            with contextlib.suppress(OSError):
                os.remove(stale)
        where = f"the repository {tree.unit}" if tree.unit else "the whole tree"
        gap = (
            f"the packages of {where} were not listed, so one that no project's own run "
            f"can see ({missed_example}, for one) is missing: "
            f"{why or 'cdxgen wrote no BOM'}"
        )
        LOG.warning("Not assessed: %s.", gap)
        gaps.append(gap)
    return documents, gaps


def _introspection_coverage_gaps(introspection_file: str) -> List[str]:
    """The coverage gaps one per-root introspection report states, as
    reasons a scan can name for that root.

    cdxgen's report lists the ecosystems it found markers for but could not
    assess; the wording keeps the ecosystem and the determining rule detail
    so the reason says what a build or an install would have fixed.
    """
    from custom_json_diff.lib.utils import json_load as _json_load

    report = _json_load(introspection_file, log=LOG)
    gaps: List[str] = []
    if not isinstance(report, dict):
        return gaps
    overall = report.get("overall") or {}
    for ecosystem in report.get("coverageGaps") or []:
        if isinstance(ecosystem, dict):
            name = ecosystem.get("ecosystem") or ecosystem.get("state") or "unknown"
            detail = ""
            for reason in ecosystem.get("tierReasons") or []:
                if isinstance(reason, dict) and reason.get("determining"):
                    detail = str(reason.get("detail") or "")
                    break
            gaps.append(f"cdxgen could not assess the {name} ecosystem: {detail}".strip(": "))
    if (
        not gaps
        and isinstance(overall, dict)
        and overall.get("tier")
        not in (
            None,
            "resolved",
            "lockfile",
        )
    ):
        score = overall.get("score")
        gaps.append(f"cdxgen rated the project's fidelity {overall.get('tier')} ({score}/100)")
    return gaps


def _evinse_index_for_bom(bom_file, source_root=None, scan_root=None):
    """The evinse evidence index of one BOM document, or None.

    The index maps the BOM's use-site occurrence locations to the purls they
    carry, and is what the reachability adapters join a raw record to a
    package through. A BOM that cannot be read gives no index, and the
    adapters then keep their report-side behaviour.
    """
    if not bom_file or not os.path.isfile(bom_file):
        return None
    try:
        from analysis_lib.evidence.adapters.evinse import build_evinse_index

        return build_evinse_index(bom_file, source_root=source_root, scan_root=scan_root)
    except ImportError:
        return None


def _load_tool_report(
    tool, path, is_report_ok, json_load, require_report=False, fail_on_error=False
):
    """Load a reachability tool's report JSON, or return None.

    When ``require_report`` is set, a file that is not a *tool* report (e.g.
    an atom-produced semantics slice that happens to share the path) is
    rejected by validating its structural shape -- this is how we tell
    cdxgen's persisted report apart from any other
    ``*-semantics.slices.json``. When not required (the direct-run
    fallback), a shape mismatch only warns.
    """
    if not path or not os.path.exists(path):
        return None
    try:
        data = json_load(path, log=LOG)
    except Exception as e:
        if fail_on_error:
            raise ScanFailureError(f"Could not read {tool} report {path}: {e}") from e
        LOG.debug("Could not read %s report %s: %s", tool, path, e)
        return None
    if not isinstance(data, dict):
        return None
    if not is_report_ok(data):
        if require_report:
            return None
        LOG.warning("%s report shape was not recognized; conversion may be incomplete.", tool)
    return data


def _slices_owner_type(path: str, scan_dir: Optional[str] = None) -> Optional[str]:
    """The project type a slices file's place in the layout names.

    The current layout keeps one project's slices files in
    ``slices/<type>/<token>/`` (an absolute path is read relative to
    ``scan_dir``); the prefixed names of the earlier layout
    (``go-usages.slices.json``) name it in the stem, as far as one of the
    tools' type tokens matches.
    """
    from depscan.lib.config import UNIVERSAL_SCAN_TYPE
    from depscan.lib.scan_directory import SLICES_DIR, layout_place

    place = layout_place(str(path), scan_dir)
    if place is not None and place[0] == SLICES_DIR:
        return place[2]
    name = os.path.basename(str(path))
    for tool in _REACHABILITY_TOOLS:
        for prefix in (tool.default_prefix, *tool.project_types):
            if prefix != UNIVERSAL_SCAN_TYPE and name.startswith(f"{prefix}-"):
                return prefix
    return None


def _options_project_type(options: Dict) -> str:
    """The one project type an option set names: the first of the list the
    scan passes, or ``universal`` when the scan names none."""
    value = options.get("project_type")
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    return str(value) if value else "universal"


def _fallback_report_dir(bom_dir: str, producer: str, options: Dict) -> str:
    """The directory a direct fallback run writes ``producer``'s raw reports
    into.

    The layout gives every producer of every project its own directory,
    ``analysis/<producer>/<type>/<token>/``, computed from the scan the
    options describe (``reports_dir``, ``project_type``, ``project_token``).
    A caller outside the scan directory layout keeps the reports beside the
    BOM under ``analysis/<producer>/``.
    """
    reports_dir = options.get("reports_dir")
    if reports_dir and os.path.isdir(str(reports_dir)):
        return analysis_producer_dir(
            str(reports_dir),
            producer,
            _options_project_type(options),
            options.get("project_token"),
            options.get("project_unit"),
        )
    directory = analysis_report_dir(bom_dir, producer)
    subdir = options.get("analysis_subdir")
    if subdir:
        directory = os.path.join(directory, str(subdir))
    return directory


def _scan_relative(source: str, options: Dict, path: Optional[str] = None) -> str:
    """A record source spelled relative to the scan directory when the file
    lives in it, and the file's base name when it does not, so no source is
    ever absolute."""
    reports_dir = options.get("reports_dir")
    if path and reports_dir and os.path.isdir(str(reports_dir)):
        from depscan.lib.scan_directory import recorded_path

        return recorded_path(path, str(reports_dir))
    if path and not os.path.isabs(path):
        return source
    return os.path.basename(source)


def _fallback_source_for(tool: "ReachabilityTool", options: Dict) -> str:
    """The place of the raw report a fallback run leaves behind, as a path
    relative to the scan directory with forward slashes."""
    name = tool.fallback_source.replace(os.sep, "/").rsplit("/", 1)[-1]
    reports_dir = options.get("reports_dir")
    if reports_dir and os.path.isdir(str(reports_dir)):
        from depscan.lib.scan_directory import recorded_path

        directory = analysis_producer_dir(
            str(reports_dir),
            tool.name,
            _options_project_type(options),
            options.get("project_token"),
            options.get("project_unit"),
        )
        return recorded_path(os.path.join(directory, name), str(reports_dir))
    return tool.fallback_source


def _load_rusi_report(path, is_report_ok, json_load, require_report=False, fail_on_error=False):
    """Load a rusi report JSON, or return None."""
    return _load_tool_report("rusi", path, is_report_ok, json_load, require_report, fail_on_error)


def _load_golem_report(path, is_report_ok, json_load, require_report=False, fail_on_error=False):
    """Load a golem report JSON, or return None."""
    return _load_tool_report("golem", path, is_report_ok, json_load, require_report, fail_on_error)


def _load_dosai_report(path, is_report_ok, json_load, require_report=False, fail_on_error=False):
    """Load a dosai report JSON, or return None."""
    return _load_tool_report("dosai", path, is_report_ok, json_load, require_report, fail_on_error)


def _load_dosai_artifact(path, label, json_load, fail_on_error):
    """Read one raw dosai artifact (methods or dataflows), or return None.

    ``json_load`` swallows ``JSONDecodeError`` and returns ``{}`` (issue #523),
    so a corrupt artifact looks exactly like an empty one. A file with bytes on
    disk that parses to nothing is therefore treated as unreadable, which under
    ``fail_on_error`` aborts the scan instead of quietly downgrading the VDR.
    A genuinely empty artifact stays soft: the caller fails only when both
    artifacts are missing. Every degraded outcome is warned about, since the
    scan then continues with less reachability data than the user asked for.
    """
    if not path or not os.path.exists(path):
        LOG.warning(
            "dosai did not produce a %s report. Reachability analysis will be incomplete.",
            label,
        )
        return None
    try:
        data = json_load(path, log=LOG)
    except Exception as e:
        if fail_on_error:
            raise ScanFailureError(f"Could not read dosai {label} report {path}: {e}") from e
        LOG.warning(
            "Could not read the dosai %s report %s: %s. Reachability analysis will be incomplete.",
            label,
            path,
            e,
        )
        return None
    if not data:
        if fail_on_error and os.path.getsize(path) > 0:
            raise ScanFailureError(f"dosai {label} report {path} was unreadable or empty.")
        LOG.warning(
            "The dosai %s report %s is empty or unreadable. Reachability analysis will be incomplete.",
            label,
            path,
        )
    return data


def _load_dosai_report_value(data, is_report_ok):
    """Validate an already-parsed combined dosai report dict (no file read)."""
    if not isinstance(data, dict):
        return None
    if not is_report_ok(data):
        LOG.warning("dosai report shape was not recognized; conversion may be incomplete.")
    return data


#: The command output the language tool runners return when they skip
#: because the tool or the runtime it needs is missing.
_MISSING_TOOL_OUTPUTS = frozenset(
    {
        "rusi binary not found",
        "golem binary not found",
        "go toolchain not found",
        "kosi binary not found",
        "dosai binary not found",
        ".NET runtime not found",
    }
)


def _warn_missing_tool(tool_name: str, res, options) -> None:
    """Warn that a runner skipped for a missing tool, when nothing else will.

    The runners log a missing tool at debug level only. When the doctor
    report explains why the capability is unavailable, the reachability
    dispatch warns with that reason; this line covers a scan without a
    doctor report (a server request) or one whose report missed the gap, so
    a missing tool still gives exactly one warning."""
    output = getattr(res, "command_output", None)
    if not getattr(res, "skipped", False) or output not in _MISSING_TOOL_OUTPUTS:
        return
    if _capability_unavailable_reason(tool_name, options or {}) is not None:
        return
    LOG.warning(
        "%s reachability was not assessed: %s. Install cdxgen-plugins-bin, or run "
        "`depscan doctor` to see what it needs.",
        tool_name,
        output,
    )


def _run_rusi_fallback(src_dir, bom_dir, options, is_report_ok, json_load):
    """Invoke rusi directly when cdxgen did not produce a report. Returns the
    parsed report or None. Kept as a fallback so reachability still works when
    cdxgen/plugins are unavailable."""
    fail_on_error = bool(options.get("fail_on_error"))
    try:
        from xbom_lib.rusi import run_rusi
    except ImportError as e:
        if fail_on_error:
            raise ScanFailureError(f"rusi runner unavailable: {e}") from e
        LOG.debug("rusi runner unavailable: %s", e)
        return None
    report_path = os.path.join(_fallback_report_dir(bom_dir, "rusi", options), "rusi.json")
    # Backend safety gate (per rusi THREAT_MODEL). ``stable`` is parsing-only
    # and safe on untrusted repos; ``compiler`` builds the target and runs
    # only when ``[tools.rusi] args`` carries ``--backend compiler``, which
    # run_rusi reads out of the arguments.
    with tool_activity("rusi", _project_label(src_dir)):
        res = run_rusi(
            src_dir,
            report_path,
            backend=RUSI_DEFAULT_BACKEND,
            callgraph_mode=RUSI_DEFAULT_CALLGRAPH_MODE,
            dataflow_mode=RUSI_DEFAULT_DATAFLOW_MODE,
            extra_args=tool_settings.extra_args(options, "rusi"),
            extra_env=tool_settings.extra_env(options, "rusi"),
            internal_packages=options.get("internal_packages"),
            logger=LOG,
        )
    _warn_missing_tool("rusi", res, options)
    if res.skipped or not res.success or not os.path.exists(report_path):
        if fail_on_error:
            raise ScanFailureError(
                f"rusi reachability failed (skipped={res.skipped}, "
                f"success={res.success}, report={report_path}); no slices were produced."
            )
        return None
    return _load_rusi_report(
        report_path, is_report_ok, json_load, require_report=False, fail_on_error=fail_on_error
    )


def _run_golem_fallback(src_dir, bom_dir, options, is_report_ok, json_load):
    """Invoke golem directly when cdxgen did not produce a report. Returns the
    parsed report or None. Kept as a fallback so reachability still works when
    cdxgen/plugins are unavailable."""
    fail_on_error = bool(options.get("fail_on_error"))
    try:
        from xbom_lib.golem import run_golem
    except ImportError as e:
        if fail_on_error:
            raise ScanFailureError(f"golem runner unavailable: {e}") from e
        LOG.debug("golem runner unavailable: %s", e)
        return None
    report_path = os.path.join(_fallback_report_dir(bom_dir, "golem", options), "golem.json")
    # The offline profile sets the network mode; nothing else does.
    network_mode = options.get("go_analyzer_network") or "auto"
    deep = deep_enabled(options)
    # cgo stays off unless [tools.golem] env sets CGO_ENABLED = "1"; with cgo
    # off, packages that need cgo are not loaded and their reachability is
    # missing.
    allow_cgo = tool_settings.cgo_opt_in(options)
    # The memory-safety inventory rides the same report when the scan asked
    # for the memory-safety check, so the stage reads its findings from the
    # report this run already wrote.
    extra_args = list(tool_settings.extra_args(options, "golem"))
    if options.get("memory_safety") and "--memory-safety" not in extra_args:
        extra_args.append("--memory-safety")
    with tool_activity("golem", _project_label(src_dir)):
        res = run_golem(
            src_dir,
            report_path,
            callgraph_mode=GOLEM_DEFAULT_CALLGRAPH_MODE,
            dataflow_mode=GOLEM_DEFAULT_DATAFLOW_MODE,
            network_mode=network_mode,
            deep=deep,
            allow_cgo=allow_cgo,
            extra_args=extra_args,
            extra_env=tool_settings.extra_env(options, "golem"),
            internal_packages=options.get("internal_packages"),
            logger=LOG,
        )
    _warn_missing_tool("golem", res, options)
    if res.skipped or not res.success or not os.path.exists(report_path):
        if fail_on_error:
            raise ScanFailureError(
                f"golem reachability failed (skipped={res.skipped}, "
                f"success={res.success}, report={report_path}); no slices were produced."
            )
        return None
    return _load_golem_report(
        report_path, is_report_ok, json_load, require_report=False, fail_on_error=fail_on_error
    )


def _run_kosi_fallback(src_dir, bom_dir, options, is_report_ok, json_load):
    """Invoke kosi directly. cdxgen does not persist a kosi report next to
    the BOM, so for Kotlin this is the normal path, not only a fallback.
    The syntax backend reads source only and never starts Gradle or Maven."""
    fail_on_error = bool(options.get("fail_on_error"))
    try:
        from xbom_lib.kosi import run_kosi
    except ImportError as e:
        if fail_on_error:
            raise ScanFailureError(f"kosi runner unavailable: {e}") from e
        LOG.debug("kosi runner unavailable: %s", e)
        return None
    report_path = os.path.join(_fallback_report_dir(bom_dir, "kosi", options), "kosi.json")
    # kosi's memory-safety passes run on the resolved and compile tiers
    # only; the syntax tier reads source alone and its report states that
    # it runs none. A scan with the memory-safety check asks for the
    # resolved tier, which reads the same sources plus the jars the tree
    # already holds, and never starts Gradle or Maven.
    backend = "resolved" if options.get("memory_safety") else KOSI_DEFAULT_BACKEND
    with tool_activity("kosi", _project_label(src_dir)):
        res = run_kosi(
            src_dir,
            report_path,
            backend=backend,
            logger=LOG,
            **_tool_table_arguments(options, "kosi"),
        )
    _warn_missing_tool("kosi", res, options)
    if res.skipped or not res.success or not os.path.exists(report_path):
        if fail_on_error:
            raise ScanFailureError(
                f"kosi reachability failed (skipped={res.skipped}, "
                f"success={res.success}, report={report_path}); no slices were produced."
            )
        return None
    return _load_tool_report(
        "kosi",
        report_path,
        is_report_ok,
        json_load,
        require_report=False,
        fail_on_error=fail_on_error,
    )


def _run_dosai_fallback(src_dir, bom_dir, options, is_report_ok, json_load):
    """Invoke dosai directly when cdxgen did not produce a report. Returns the
    parsed combined report ``{Metadata, methods, dataflows}`` or None. Kept as
    a fallback so reachability still works when cdxgen/plugins are
    unavailable."""
    fail_on_error = bool(options.get("fail_on_error"))
    try:
        from xbom_lib.dosai import run_dosai
    except ImportError as e:
        if fail_on_error:
            raise ScanFailureError(f"dosai runner unavailable: {e}") from e
        LOG.debug("dosai runner unavailable: %s", e)
        return None
    pattern_packs = options.get("dotnet_pattern_packs") or DOSAI_PATTERN_PACKS_DEFAULT
    # dosai takes the patterns itself (``--exclude``, relative to its path).
    exclusion_args = _accepted_exclude_argument(run_dosai, options)
    restore = options.get("dotnet_restore")
    restore_args = {"restore_outputs": restore.files} if restore and restore.files else {}
    with tool_activity("dosai", _project_label(src_dir)):
        res = run_dosai(
            src_dir,
            _fallback_report_dir(bom_dir, "dosai", options),
            pattern_packs=pattern_packs,
            logger=LOG,
            **exclusion_args,
            **restore_args,
            **_tool_table_arguments(options, "dosai"),
        )
    if restore:
        restore.unsupported = getattr(res, "restore_output_unsupported", False)
    _warn_missing_tool("dosai", res, options)
    if res.skipped or not res.success:
        if fail_on_error:
            raise ScanFailureError(
                f"dosai reachability failed (skipped={res.skipped}, "
                f"success={res.success}); no report was produced."
            )
        return None
    # Assemble a combined report from the two persisted raw artifacts (source
    # of truth). Each may be missing if dosai produced only one. NOTE:
    # json_load swallows JSONDecodeError and returns {} (issue #523), so an
    # unreadable artifact is indistinguishable from an empty one here -- under
    # fail-on-error both must abort the scan.
    methods = _load_dosai_artifact(res.methods_path, "methods", json_load, fail_on_error)
    dataflows = _load_dosai_artifact(res.dataflows_path, "dataflows", json_load, fail_on_error)
    if not methods and not dataflows:
        if fail_on_error:
            raise ScanFailureError(
                "dosai produced no usable methods/dataflows slices; reachability "
                "would silently degrade (issue #523)."
            )
        return None
    # prefer the dataflows Metadata (richest), else methods
    meta = (
        (dataflows or {}).get("Metadata") or (methods or {}).get("Metadata") or {"Tool": "Dosai"}
    )
    combined = {"Metadata": meta, "methods": methods or {}, "dataflows": dataflows or {}}
    return _load_dosai_report_value(combined, is_report_ok)


def _import_rusi_adapter():
    """Lazily import the rusi evidence adapter, the only code that knows the
    rusi report format."""
    from analysis_lib.evidence.adapters import rusi

    return rusi


def _import_golem_adapter():
    """Lazily import the golem evidence adapter, the only code that knows the
    golem report format."""
    from analysis_lib.evidence.adapters import golem

    return golem


def _import_kosi_adapter():
    """Lazily import the kosi evidence adapter, the only code that knows the
    kosi report format."""
    from analysis_lib.evidence.adapters import kosi

    return kosi


def _import_dosai_adapter():
    """Lazily import the dosai evidence adapter, the only code that knows the
    dosai report format."""
    from analysis_lib.evidence.adapters import dosai

    return dosai


def _semantics_report_names(project_types: List[str], default_prefix: str) -> Tuple[str, ...]:
    """The ``<prefix>-semantics.slices.json`` names cdxgen persists a tool's
    raw report to, for the scan's project types and the tool's default.

    Names keep their first-seen order, so the prefix cdxgen was actually
    given is looked for first.
    """
    names: List[str] = []
    for prefix in [*project_types, default_prefix]:
        name = f"{prefix}-semantics.slices.json"
        if name not in names:
            names.append(name)
    return tuple(names)


def _language_report_names(default_prefix: str, analysis_relative: str):
    """The report names ``tool`` reads from a BOM directory: the names cdxgen
    uses for its persisted report, then the raw report dep-scan's own direct
    run writes under ``analysis/<producer>/``."""
    analysis_relative = analysis_relative.replace(os.sep, "/")

    def report_names(project_types: List[str]) -> Tuple[str, ...]:
        return (*_semantics_report_names(project_types, default_prefix), analysis_relative)

    return report_names


#: The scan-directory directory of the raw reports, spelled with forward
#: slashes for the report names the adapters search by.
ANALYSIS_DIR_STR = "analysis"


def _dosai_report_names(project_types: List[str]) -> Tuple[str, ...]:
    """The dosai report names a BOM directory may hold, in the order they are
    looked at: the two raw artifacts of dep-scan's own direct run, a combined
    report under ``analysis/dosai/``, the report cdxgen persists under the
    research BOM profile, and the cdxgen evinse name."""
    names = [
        os.path.join(ANALYSIS_DIR_STR, "dosai", "dotnet-dataflows.json"),
        os.path.join(ANALYSIS_DIR_STR, "dosai", "dotnet-methods.json"),
        *_semantics_report_names(project_types, "dotnet"),
        "csharp-data-flow.slices.json",
    ]
    return tuple(name.replace(os.sep, "/") for name in names)


@dataclass(frozen=True)
class ReachabilityTool:
    """The parts of a reachability analyzer that differ per language tool.

    :func:`_run_reachability_tool` walks the same steps for every tool: find
    the tool's report (the one cdxgen persisted, else a direct run through
    the fallback) and hand it to the tool's evidence adapter, which returns
    the records. Everything specific to one tool is described here and
    nowhere else.
    """

    name: str
    #: Project-type tokens that select this tool; cdxgen's label plus the
    #: aliases depscan accepts, so an alternate token never silently skips
    #: reachability.
    project_types: tuple
    default_prefix: str
    #: The converted reachables slice this tool's earlier runs wrote. Nothing
    #: writes it any more; the name stays so a stale file of an earlier run
    #: is cleared instead of read.
    slice_file: str
    #: Lazy import of the evidence adapter behind the shared interface.
    import_adapter: Callable
    #: Direct run when cdxgen produced no report.
    run_fallback: Callable
    #: Raised (under ``--fail-on-error``) or recorded when no report was found.
    no_report_error: str
    #: The raw report names this tool reads from a BOM directory, as
    #: directory-relative forward-slash paths, in look-up order.
    report_names: Callable[[List[str]], Tuple[str, ...]]
    #: The place of the raw report a direct fallback run leaves behind, as a
    #: directory-relative forward-slash path. It names the records' source
    #: when the scan ran the tool itself.
    fallback_source: str = ""
    #: The purl type that selects this tool on a universal-typed scan, whose
    #: type token names no language. Empty for a tool the purl of a
    #: component cannot select.
    purl_type: str = ""
    #: File names (or ``*.ext`` suffixes) that mark a directory as a project
    #: of this tool's language. A tool with no exclusion argument of its own
    #: is started on a project root that survives the ``--exclude``
    #: patterns instead of the scan root; empty for a tool that takes the
    #: patterns itself.
    project_markers: tuple = ()


def _remove_tool_slice(path: str) -> None:
    """Delete one tool slice file if it exists."""
    try:
        os.remove(path)
        LOG.debug("Removed the reachability slice %s left by an earlier run.", path)
    except FileNotFoundError:
        pass
    except OSError as e:
        LOG.debug("Could not remove the reachability slice %s: %s", path, e)


def _remove_tool_outputs(directory: str, tool: "ReachabilityTool") -> None:
    """Delete what ``tool`` wrote into ``directory`` on an earlier run.

    The converted reachables slice and its split parts (``<base>-<n>.json``)
    read as this scan's reachability evidence when present, so a run that
    does not produce them must not find them there. The converted slices are
    no longer written; the names stay for the cleanup.
    """
    primary = os.path.join(directory, tool.slice_file)
    _remove_tool_slice(primary)
    base, ext = os.path.splitext(primary)
    for part in glob.glob(glob.escape(base) + "-*" + ext):
        if part[len(base) + 1 : len(part) - len(ext)].isdigit():
            _remove_tool_slice(part)


def clear_tool_outputs(directory: str) -> None:
    """Delete every language tool's converted slices, the raw reports cdxgen
    persisted for the tools, and the evidence files left in ``directory``.

    A source scan writes the BOMs under ``boms/``, the slices under
    ``slices/`` and the raw reports under ``analysis/`` of the reports
    directory it generates the BOM into. When that directory is reused, a
    later scan must not read any of it as its own: the projects of a tree
    change between scans, and an earlier store is never merged into this
    scan's records. The three directories are removed whole, which also
    takes the files of projects the tree no longer holds, but only when the
    directory is an earlier scan's: it holds the manifest, the projects file
    or the evidence store a scan writes. A reports directory the user
    pointed at a folder of their own (``-o .`` in a repository that keeps an
    ``analysis/`` folder) never loses it. The legacy names of the earlier
    layouts at the top of the directory are removed file by file. A BOM
    directory the user supplies is an input and is never cleared.
    """
    import shutil

    from depscan.lib.scan_directory import (
        ANALYSIS_DIR,
        BOMS_DIR,
        EVIDENCE_DB_FILE,
        EVIDENCE_FILE,
        MANIFEST_FILE,
        PROJECTS_FILE,
        SLICES_DIR,
    )

    if not directory or not os.path.isdir(directory):
        return
    earlier_scan = any(
        os.path.isfile(os.path.join(directory, name))
        for name in (MANIFEST_FILE, PROJECTS_FILE, EVIDENCE_DB_FILE, EVIDENCE_FILE)
    )
    for name in (BOMS_DIR, SLICES_DIR, ANALYSIS_DIR) if earlier_scan else ():
        layout_dir = os.path.join(directory, name)
        if os.path.isdir(layout_dir) and not os.path.islink(layout_dir):
            shutil.rmtree(layout_dir, ignore_errors=True)
    for tool in _REACHABILITY_TOOLS:
        _remove_tool_outputs(directory, tool)
    for name in (EVIDENCE_DB_FILE, EVIDENCE_FILE, PROJECTS_FILE):
        _remove_tool_slice(os.path.join(directory, name))
    for path in glob.glob(os.path.join(glob.escape(directory), "*-semantics.slices.json")):
        _remove_tool_slice(path)


def _doctor_tool_version(analyzer: str, options: Dict) -> str:
    """The version the doctor report read for ``analyzer``, or the empty
    string when there is none. The adapters prefer the version the report
    itself states; this is the caller's best effort beside it."""
    report = options.get("doctor_report")
    if report is None:
        return ""
    status = (report.tools_by_name() or {}).get(analyzer)
    return str(status.version or "") if status is not None else ""


def _extract_report_records(
    tool: "ReachabilityTool",
    report,
    source: str,
    bom_data: Dict,
    options: Dict,
    fail_on_error: bool,
    source_root: Optional[str] = None,
    evinse_index=None,
) -> AdapterResult:
    """Hand one raw report to the tool's evidence adapter, the only code
    that knows the report format.

    The BOM components and the metadata.component root go in for the purl
    reconciliation; dosai takes the built alias index instead.
    ``source_root`` is the scanned source directory, which the adapters
    make the report's file paths relative to. An adapter
    result that is not assessed reads as a downgrade the user asked to hear
    about: under ``--fail-on-error`` it raises, elsewhere it is returned and
    recorded.
    """
    adapter = tool.import_adapter()
    producer_version = _doctor_tool_version(tool.name, options)
    components = bom_data.get("components", []) or []
    extra = []
    meta_comp = (bom_data.get("metadata") or {}).get("component")
    if isinstance(meta_comp, dict):
        extra.append(meta_comp)
    if tool.name == "dosai":
        bom_index = adapter.build_bom_purl_index(components, extra_components=extra)
        result = adapter.extract(
            report,
            source=source,
            producer_version=producer_version,
            bom_index=bom_index,
            source_root=source_root,
            scan_root=options.get("scan_root"),
            evinse_index=evinse_index,
        )
    else:
        # rusi leaves versions out, and the BOM's graph says which one is used.
        graph = {"bom_dependencies": bom_data.get("dependencies")} if tool.name == "rusi" else {}
        result = adapter.extract(
            report,
            source=source,
            producer_version=producer_version,
            bom_components=components,
            extra_components=extra,
            source_root=source_root,
            scan_root=options.get("scan_root"),
            evinse_index=evinse_index,
            **graph,
        )
    if result.status != "completed" and fail_on_error and result.reason:
        raise ScanFailureError(f"{tool.name} reachability was not assessed: {result.reason}")
    return result


def _bom_carries_purl_type(bom_file: Optional[str], purl_type: str) -> bool:
    """Whether a BOM's components carry a purl of the given type.

    An unreadable or missing BOM selects nothing. Only the purl prefix is
    read, so a component with no purl at all never selects a tool."""
    if not bom_file or not os.path.isfile(bom_file):
        return False
    bom_data = json_load(bom_file, log=LOG) or {}
    prefix = f"pkg:{purl_type}/"
    return any(
        isinstance(component.get("purl"), str) and component["purl"].startswith(prefix)
        for component in bom_data.get("components", []) or []
    )


def _run_reachability_tool(
    bom_file, src_dir, options, tool, evinse_index=None
) -> Optional[AdapterResult]:
    """Run one reachability tool and hand its raw report to its adapter.

    Returns None when the tool did not apply: the project type does not
    select it, reachability is off, or there is no BOM to reconcile against.
    Otherwise the tool's :class:`AdapterResult` comes back, completed with
    the records or not assessed with the reason. Gracefully degrades when the
    tool is missing, so other languages and binary-less environments are
    unaffected; ``--fail-on-error`` turns every degradation into a
    :class:`ScanFailureError`.

    The raw report keeps the place it was found at and nothing else is
    written: the enrichment stage merges the adapter's records into the
    evidence store.
    """
    if not options:
        return None
    project_type_list: List[str] = options.get("project_type") or []
    if not any(pt in tool.project_types for pt in project_type_list):
        # A universal scan names no language, but its BOM's components do:
        # the tool applies when they carry its purl type. cdxgen is invoked
        # with the universal type too, so its own dispatch never reaches the
        # language analysis either; this gate is what runs it at all. Only
        # semantic reachability starts a language tool this way: the
        # default analyzer reads cdxgen's usage records and must not turn
        # a universal scan of a large tree into a multi-minute analysis.
        if not (
            tool.purl_type
            and options.get("reachability_analyzer") == SEMANTIC_REACHABILITY_ANALYZER
            and UNIVERSAL_SCAN_TYPE in project_type_list
            and _bom_carries_purl_type(bom_file, tool.purl_type)
        ):
            return None
    if bom_file:
        # A slice left by an earlier scan must not outlive a run where this
        # tool does not produce one, or the analyzer would read as completed.
        _remove_tool_outputs(os.path.dirname(os.path.abspath(bom_file)), tool)
    if options.get("reachability_analyzer") == "off":
        return None
    if not bom_file or not os.path.exists(bom_file):
        return None
    fail_on_error = bool(options.get("fail_on_error"))
    from custom_json_diff.lib.utils import json_load as _json_load

    bom_dir = os.path.dirname(os.path.abspath(bom_file))
    # The layout gives the run its slices directory; the report cdxgen
    # persisted lands there as semantics.slices.json, and its place in the
    # scan directory names the records' source. The prefixed names of the
    # earlier layout are still looked at, so a directory written by an
    # earlier alpha reads the same way.
    prefix = options.get("slices_prefix") or (
        project_type_list[0] if project_type_list else tool.default_prefix
    )
    slices_dir = options.get("slices_dir")
    candidates: List[Tuple[str, str]] = []
    if slices_dir:
        candidates.append(
            (os.path.join(str(slices_dir), "semantics.slices.json"), "semantics.slices.json")
        )
    candidates.append((os.path.join(bom_dir, f"{prefix}-semantics.slices.json"), ""))
    # PRIMARY: prefer the report cdxgen already produced. Under ``--profile
    # research`` cdxgen runs the tool and persists the FULL raw report to the
    # ``--semantics-slices-file`` path. Consuming that means depscan need NOT
    # re-spawn the tool when cdxgen + plugins are available, and it reads the
    # FULL original report (call graph + data-flow slices), not the projected
    # subset cdxgen embeds in the SBOM.
    cdxgen_report_path = None
    source = None
    for candidate_path, candidate_source in candidates:
        if os.path.isfile(candidate_path):
            cdxgen_report_path = candidate_path
            source = candidate_source or os.path.basename(candidate_path)
            break
    if cdxgen_report_path is None:
        cdxgen_report_path, legacy_source = candidates[0]
        if not source:
            source = legacy_source or os.path.basename(cdxgen_report_path)
    report = _load_tool_report(
        tool.name,
        cdxgen_report_path,
        _is_report_ok(tool),
        _json_load,
        require_report=True,
        fail_on_error=fail_on_error,
    )
    source = _scan_relative(
        source or os.path.basename(cdxgen_report_path), options, cdxgen_report_path
    )
    restore = None
    if report is not None:
        LOG.debug(
            "%s reachability: using cdxgen-produced report at %s",
            tool.name,
            cdxgen_report_path,
        )
        if (
            options.get("memory_safety")
            and src_dir
            and os.path.isdir(src_dir)
            and (
                (
                    tool.name == "golem"
                    and isinstance(report, dict)
                    and not isinstance(report.get("memorySafetyFindings"), list)
                )
                or (
                    tool.name == "kosi"
                    and isinstance(report, dict)
                    and isinstance(report.get("options"), dict)
                    and str(report["options"].get("backend") or "") == "syntax"
                )
            )
        ):
            # The report answers reachability, but the memory-safety check
            # was on and the report cannot carry its findings: cdxgen's
            # golem run runs the inventory only when its own flag asked,
            # and kosi's syntax tier runs no memory-safety passes at all.
            # The tool runs again itself (the fallback adds the pass, or
            # the resolved tier that does run them) and keeps its report
            # under analysis/, so the check reads findings and not a
            # report that could not have carried any. A rerun that did not
            # finish leaves the readable report in place.
            rerun = tool.run_fallback(src_dir, bom_dir, options, _is_report_ok(tool), _json_load)
            if rerun is not None:
                report = rerun
                source = _fallback_source_for(tool, options)
    else:
        # FALLBACK: cdxgen did not produce a report (plugins unavailable, or
        # reachability invoked without cdxgen). Run the tool directly; it
        # writes its raw report under analysis/<producer>/.
        target, skipped_reason = _fallback_target(tool, src_dir, options)
        if skipped_reason:
            LOG.warning("%s reachability was not assessed: %s", tool.name, skipped_reason)
            if fail_on_error:
                raise ScanFailureError(skipped_reason)
            return not_assessed(skipped_reason)
        if tool.name == "dosai":
            restore = restore_outputs(
                [(_json_load(bom_file, log=LOG), src_dir)], target, options.get("allowed_paths")
            )
            options = {**options, "dotnet_restore": restore}
        report = tool.run_fallback(target, bom_dir, options, _is_report_ok(tool), _json_load)
        source = _fallback_source_for(tool, options)
    if report is None:
        if fail_on_error:
            raise ScanFailureError(tool.no_report_error)
        # The doctor table is the single source of what each analyzer needs;
        # when it explains the missing report, say so. The step itself
        # degrades exactly as it did before the table was consulted.
        reason = _capability_unavailable_reason(tool.name, options)
        if reason:
            LOG.warning("%s reachability was not assessed: %s", tool.name, reason)
        else:
            LOG.debug("No %s report available; reachability via %s skipped.", tool.name, tool.name)
        return not_assessed(reason or tool.no_report_error)

    bom_data = _json_load(bom_file, log=LOG) or {}
    result = _extract_report_records(
        tool,
        report,
        source,
        bom_data,
        options,
        fail_on_error,
        source_root=src_dir,
        evinse_index=evinse_index,
    )
    if result.status == "completed":
        LOG.debug(
            "%s reachability: the adapter built %d records from %s",
            tool.name,
            len(result.records),
            source,
        )
        if restore:
            _state_restore_gaps(result, restore, src_dir, options)
    else:
        LOG.warning("%s reachability was not assessed: %s", tool.name, result.reason)
    return result


def _state_restore_gaps(result: AdapterResult, restore, src_dir, options) -> None:
    """Add a caveat to the dosai result for the restore output dosai could not
    read. A project of a per-project scan logs nothing: that scan logs the
    caveats of all projects once."""
    from analysis_lib.evidence import EvidenceCaveat

    scan_root = options.get("scan_root")
    result.caveats.extend(
        EvidenceCaveat(kind="coverage-gap", detail=detail)
        for detail in restore_gaps(
            restore,
            src_dir,
            label_root=scan_root,
            extra_args=tool_settings.extra_args(options, "dosai"),
        )
    )
    if not scan_root:
        _log_restore_gaps(result)


def _log_restore_gaps(result: Optional[AdapterResult]) -> None:
    """Log the restore output dosai could not read, the only coverage gaps a
    dosai result has."""
    for caveat in result.caveats if result else ():
        if caveat.kind == "coverage-gap":
            LOG.warning("dosai: %s.", caveat.detail)


def _tool_table_arguments(options, tool: str) -> Dict[str, Any]:
    """The ``extra_args`` and ``extra_env`` keywords for a runner, from the
    ``[tools.<tool>]`` table of the options; nothing when the table adds
    neither, so a scan without a table calls the runner as it always did."""
    keywords: Dict[str, Any] = {}
    args = tool_settings.extra_args(options, tool)
    env = tool_settings.extra_env(options, tool)
    if args:
        keywords["extra_args"] = args
    if env:
        keywords["extra_env"] = env
    return keywords


def _accepted_exclude_argument(runner: Callable, options) -> Dict[str, Any]:
    """``{"exclude": patterns}`` when the scan has ``--exclude`` patterns and
    ``runner`` accepts an ``exclude`` parameter, else nothing. The check is
    on the installed signature, so a runner or tool without the parameter
    still works and the caller's own target filtering stays the guard."""
    exclusions = ExclusionSet.from_options(options)
    if exclusions and "exclude" in inspect.signature(runner).parameters:
        return {"exclude": list(exclusions.patterns)}
    return {}


def _fallback_target(tool: "ReachabilityTool", src_dir, options) -> Tuple[str, Optional[str]]:
    """The directory a fallback run of ``tool`` starts on, and the reason no
    run can start.

    Without ``--exclude`` patterns (or for a tool that takes them itself)
    this is the scan root. A tool that has no exclusion argument analyses
    whatever sits below the directory it is given, so with patterns it is
    given the one project root the patterns leave, and a scan root that is a
    project itself stays the target. No surviving root, or several of them
    after a pattern removed one (one run covers one directory), gives a
    reason instead of a run that would read excluded trees.
    """
    exclusions = ExclusionSet.from_options(options)
    if not exclusions or not tool.project_markers or not os.path.isdir(src_dir):
        return src_dir, None
    everything = ExclusionSet()
    all_roots = project_roots(src_dir, everything, tool.project_markers, _skipped_dirs())
    kept = project_roots(src_dir, exclusions, tool.project_markers, _skipped_dirs())
    if kept == all_roots:
        return src_dir, None
    if not kept:
        return src_dir, (
            f"every {tool.name} project below the scan path matches an --exclude pattern, "
            "so there is nothing to analyse"
        )
    if len(kept) == 1:
        return kept[0], None
    return src_dir, (
        f"the --exclude patterns remove some of the {len(all_roots)} {tool.name} projects "
        f"below the scan path and {len(kept)} remain; {tool.name} analyses one directory "
        "per run, so scan one project directory or exclude none of them"
    )


def _skipped_dirs() -> Tuple[str, ...]:
    """Directory names no walk of dep-scan's own enters (VCS data and
    dependency caches)."""
    return (".git", "node_modules", ".hg", ".svn")


def _is_report_ok(tool: "ReachabilityTool") -> Callable:
    """The report-shape check of ``tool``'s adapter, used to tell the report
    cdxgen persisted apart from any other file that shares the path. Every
    adapter names it after its own report, as ``is_<tool>_report``."""
    return getattr(tool.import_adapter(), f"is_{tool.name}_report")


RUSI_TOOL = ReachabilityTool(
    name="rusi",
    # cdxgen labels Cargo projects "rust"; accept "cargo"/"crates" aliases.
    project_types=("rust", "cargo", "crates"),
    purl_type="cargo",
    project_markers=("Cargo.toml",),
    default_prefix="rust",
    slice_file=RUSI_REACHABLES_SLICE_FILE,
    import_adapter=_import_rusi_adapter,
    run_fallback=_run_rusi_fallback,
    no_report_error=(
        "No rusi report was available for this Rust project; reachability was not assessed."
    ),
    report_names=_language_report_names("rust", "analysis/rusi/rusi.json"),
    fallback_source=os.path.join(ANALYSIS_DIR_STR, "rusi", "rusi.json").replace(os.sep, "/"),
)

GOLEM_TOOL = ReachabilityTool(
    name="golem",
    project_types=("go", "golang"),
    purl_type="golang",
    project_markers=("go.mod", "go.work"),
    default_prefix="go",
    slice_file=GOLEM_REACHABLES_SLICE_FILE,
    import_adapter=_import_golem_adapter,
    run_fallback=_run_golem_fallback,
    no_report_error=(
        "No golem report was available for this Go project; reachability was not assessed."
    ),
    report_names=_language_report_names("go", "analysis/golem/golem.json"),
    fallback_source=os.path.join(ANALYSIS_DIR_STR, "golem", "golem.json").replace(os.sep, "/"),
)

KOSI_TOOL = ReachabilityTool(
    name="kosi",
    # cdxgen labels Kotlin projects "kotlin" (alias "kt") and Android ones
    # "android". Pure-Java Gradle builds are left to atom.
    project_types=("kotlin", "kt", "android"),
    # kosi keeps the project-type gate alone, with no purl type: Kotlin and
    # plain Java components share the maven purl type, so a purl cannot tell
    # them apart, and a wrong kosi run over a Java build costs more than the
    # run a universal scan of a Kotlin project misses.
    project_markers=(
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
        "pom.xml",
    ),
    default_prefix="kotlin",
    slice_file=KOSI_REACHABLES_SLICE_FILE,
    import_adapter=_import_kosi_adapter,
    run_fallback=_run_kosi_fallback,
    no_report_error=(
        "No kosi report was available for this Kotlin project; reachability was not assessed."
    ),
    report_names=_language_report_names("kotlin", "analysis/kosi/kosi.json"),
    fallback_source=os.path.join(ANALYSIS_DIR_STR, "kosi", "kosi.json").replace(os.sep, "/"),
)

DOSAI_TOOL = ReachabilityTool(
    name="dosai",
    # cdxgen labels .csproj projects "dotnet"; accept csharp/nuget aliases.
    project_types=("dotnet", "csharp", "nuget"),
    purl_type="nuget",
    default_prefix="dotnet",
    slice_file=DOSAI_REACHABLES_SLICE_FILE,
    import_adapter=_import_dosai_adapter,
    run_fallback=_run_dosai_fallback,
    no_report_error=(
        "No dosai report was available for this .NET project; reachability "
        "was not assessed and the VDR would silently downgrade (issue #523)."
    ),
    report_names=_dosai_report_names,
    fallback_source=os.path.join(ANALYSIS_DIR_STR, "dosai", "dotnet-dataflows.json").replace(
        os.sep, "/"
    ),
)


#: Every reachability tool, for the code that reasons about the set rather
#: than one tool: which analyzers a scan's project types could use.
_REACHABILITY_TOOLS = (RUSI_TOOL, GOLEM_TOOL, KOSI_TOOL, DOSAI_TOOL)


def reachability_analyzers_for_types(project_types: List[str]) -> List[str]:
    """The reachability analyzers a scan with these project types could use.

    atom applies to every scan, because every language can carry reachables
    slices. A language tool applies when one of the scan's project types
    selects it, and a BOM directory or universal scan can hold packages of
    any language, so every analyzer applies to those. The tool tables above
    stay the only place that knows which type selects which tool.
    """
    from depscan.lib.config import UNIVERSAL_SCAN_TYPE

    types = list(project_types or [])
    analyzers = ["atom"]
    aggregate = any(t in ("bom", UNIVERSAL_SCAN_TYPE) for t in types)
    for tool in _REACHABILITY_TOOLS:
        if aggregate or any(t in tool.project_types for t in types):
            analyzers.append(tool.name)
    return analyzers


def reachability_slice_files() -> Dict[str, str]:
    """The converted reachables slice name of each language tool, by tool
    name.

    No tool writes these files. The names let the stale-output cleanup
    remove a file an earlier dep-scan version left, and keep atom's adapter
    from reading such a file as atom's own output.
    """
    return {tool.name: tool.slice_file for tool in _REACHABILITY_TOOLS}


def slices_output_dir(
    reports_dir: str, project_type: str, token: Optional[str] = None, unit: Optional[str] = None
) -> str:
    """The ``slices/<type>/<token>/`` directory of one project's slices
    files and OpenAPI document, created so cdxgen can be given the final
    paths. A workspace scan holds the repository one level above the type
    (``slices/<unit>/<type>/<token>/``). A scan with one project per type
    uses the token ``root``."""
    from depscan.lib.scan_directory import SLICES_DIR

    parts = [reports_dir, SLICES_DIR]
    if unit:
        parts.append(unit)
    parts += [project_type, token or "root"]
    directory = os.path.join(*parts)
    os.makedirs(directory, exist_ok=True)
    return directory


def analysis_producer_dir(
    reports_dir: str,
    producer: str,
    project_type: str,
    token: Optional[str] = None,
    unit: Optional[str] = None,
) -> str:
    """The ``analysis/<producer>/<type>/<token>/`` directory of one
    producer's raw reports for one project, created so a run lands in its
    final place. A workspace scan holds the repository one level above the
    type. A scan with one project per type uses the token ``root``."""
    from depscan.lib.scan_directory import ANALYSIS_DIR

    parts = [reports_dir, ANALYSIS_DIR, producer]
    if unit:
        parts.append(unit)
    parts += [project_type, token or "root"]
    directory = os.path.join(*parts)
    os.makedirs(directory, exist_ok=True)
    return directory


def analysis_report_dir(bom_dir: str, producer: str) -> str:
    """The ``analysis/<producer>/`` directory for one tool's raw reports.

    dep-scan keeps the raw reports of the tools it runs itself here, next to
    the BOM they were produced for; the manifest records them as raw-report
    files. Reports cdxgen writes stay where cdxgen puts them.
    """
    from depscan.lib.scan_directory import ANALYSIS_DIR

    directory = os.path.join(bom_dir, ANALYSIS_DIR, producer)
    os.makedirs(directory, exist_ok=True)
    return directory


def _safe_token(token: Optional[str]) -> Optional[str]:
    """A project token usable as one directory name, ``root`` when none is
    given, or None when the token cannot be one.

    The token of a scan directory read back comes from
    ``depscan-projects.json``, which is input: a token that would climb out
    of its directory or name a nested path is never joined to a path."""
    value = str(token or "root")
    if value in (".", "..") or "/" in value or "\\" in value or "\0" in value:
        return None
    return value


def _layout_types(tool, tool_types) -> List[str]:
    """The ``<type>`` directory names one tool's reports may sit under: the
    scan's own types first, then the tool's, then the universal scan's."""
    from depscan.lib.config import UNIVERSAL_SCAN_TYPE

    types: List[str] = []
    for value in [*(tool_types or []), *tool.project_types, UNIVERSAL_SCAN_TYPE]:
        if value and value not in types:
            types.append(str(value))
    return types


def _unit_prefix(unit: Optional[str]) -> str:
    """The layout's unit segment with its separator, empty without a unit."""
    safe = _safe_token(unit) if unit else None
    return f"{safe}/" if safe else ""


def _layout_report_names(
    tool, tool_types, token: Optional[str], unit: Optional[str] = None
) -> List[str]:
    """The places the current layout keeps one project's report of ``tool``:
    the report cdxgen persisted at ``slices/<type>/<token>/semantics.slices.json``,
    then the raw report a direct run wrote under
    ``analysis/<tool>/<type>/<token>/``; a workspace project's places carry
    its ``unit`` one level above the type."""
    token = _safe_token(token)
    if token is None:
        return []
    types = _layout_types(tool, tool_types)
    prefix = _unit_prefix(unit)
    names = [f"slices/{prefix}{t}/{token}/semantics.slices.json" for t in types]
    if tool.fallback_source:
        base = posixpath.basename(str(tool.fallback_source))
        names.extend(f"{ANALYSIS_DIR_STR}/{tool.name}/{prefix}{t}/{token}/{base}" for t in types)
    return names


def _find_named_report(
    bom_dir,
    tool,
    tool_types,
    fail_on_error,
    token: Optional[str] = None,
    *,
    layout: bool = True,
    legacy: bool = True,
    unit: Optional[str] = None,
    prefer_memory_safety: bool = False,
):
    """The first of ``tool``'s known report names that holds a readable raw
    report, as (parsed report, directory-relative name).

    The current layout's places come first (the project ``token`` names,
    ``root`` by default), then the top-level names earlier layouts used;
    ``layout`` and ``legacy`` turn either set off. With
    ``prefer_memory_safety`` a readable report that carries no
    memory-safety findings yields to a later one that carries them, and
    answers only when no place holds a report with the findings attached:
    the durable copy cdxgen persisted can predate the pass a scan asked
    for, whose findings the direct run wrote under ``analysis/``."""
    from custom_json_diff.lib.utils import json_load as _json_load

    is_report_ok = _is_report_ok(tool)
    relatives = [
        *(_layout_report_names(tool, tool_types, token, unit) if layout else []),
        *(tool.report_names(tool_types) if legacy else []),
    ]
    first: Optional[Tuple[Any, str]] = None
    for relative in relatives:
        path = os.path.join(bom_dir, *relative.split("/"))
        if not os.path.isfile(path):
            continue
        data = _load_tool_report(
            tool.name,
            path,
            is_report_ok,
            _json_load,
            require_report=True,
            fail_on_error=fail_on_error,
        )
        if data is None:
            continue
        if not prefer_memory_safety:
            return data, relative
        if first is None:
            first = (data, relative)
        if isinstance(data, dict) and isinstance(
            data.get("memorySafetyFindings", data.get("memory_safety_findings")), list
        ):
            return data, relative
    if first is not None:
        return first
    return None, ""


def _combined_dosai_report(bom_dir, directory: str, fail_on_error):
    """The two raw artifacts of a direct dosai run in ``directory`` (relative
    to the BOM directory) as the combined report the adapter reads, exactly
    as the fallback run assembles its own; None when neither is there."""
    from custom_json_diff.lib.utils import json_load as _json_load

    dataflows_relative = f"{directory}/dotnet-dataflows.json"
    methods_relative = f"{directory}/dotnet-methods.json"
    dataflows_path = os.path.join(bom_dir, *dataflows_relative.split("/"))
    methods_path = os.path.join(bom_dir, *methods_relative.split("/"))
    if not (os.path.isfile(dataflows_path) or os.path.isfile(methods_path)):
        return None, ""
    methods = _load_dosai_artifact(
        methods_path if os.path.isfile(methods_path) else None,
        "methods",
        _json_load,
        fail_on_error,
    )
    dataflows = _load_dosai_artifact(
        dataflows_path if os.path.isfile(dataflows_path) else None,
        "dataflows",
        _json_load,
        fail_on_error,
    )
    if not methods and not dataflows:
        return None, ""
    meta = (
        (dataflows or {}).get("Metadata") or (methods or {}).get("Metadata") or {"Tool": "Dosai"}
    )
    combined = {"Metadata": meta, "methods": methods or {}, "dataflows": dataflows or {}}
    source = dataflows_relative if os.path.isfile(dataflows_path) else methods_relative
    return combined, source


def _find_dosai_report(
    bom_dir,
    tool_types,
    fail_on_error,
    token: Optional[str] = None,
    *,
    layout: bool = True,
    legacy: bool = True,
    unit: Optional[str] = None,
):
    """The dosai report a BOM directory holds, as (report, relative name).

    The current layout is looked at first: the report cdxgen persisted at
    ``slices/<type>/<token>/semantics.slices.json``, then the two raw
    artifacts of a direct run under ``analysis/dosai/<type>/<token>/``,
    assembled into the combined report. The earlier layout follows: the raw
    artifacts or a combined report under ``analysis/dosai/``, the report
    cdxgen persisted at the top and the cdxgen evinse name. ``layout`` and
    ``legacy`` turn either set off.
    """
    from custom_json_diff.lib.utils import json_load as _json_load

    adapter = _import_dosai_adapter()
    safe = _safe_token(token)
    types = _layout_types(DOSAI_TOOL, tool_types)

    def load(relative):
        path = os.path.join(bom_dir, *relative.split("/"))
        if not os.path.isfile(path):
            return None
        return _load_tool_report(
            "dosai",
            path,
            adapter.is_dosai_report,
            _json_load,
            require_report=True,
            fail_on_error=fail_on_error,
        )

    if layout and safe is not None:
        prefix = _unit_prefix(unit)
        for t in types:
            relative = f"slices/{prefix}{t}/{safe}/semantics.slices.json"
            data = load(relative)
            if data is not None:
                return data, relative
        for t in types:
            combined, source = _combined_dosai_report(
                bom_dir, f"{ANALYSIS_DIR_STR}/dosai/{prefix}{t}/{safe}", fail_on_error
            )
            if combined is not None:
                return combined, source
    if not legacy:
        return None, ""
    combined, source = _combined_dosai_report(bom_dir, f"{ANALYSIS_DIR_STR}/dosai", fail_on_error)
    if combined is not None:
        return combined, source
    candidates = []
    analysis_dir = os.path.join(bom_dir, ANALYSIS_DIR_STR, "dosai")
    raw_names = {"dotnet-dataflows.json", "dotnet-methods.json"}
    if os.path.isdir(analysis_dir):
        for name in sorted(os.listdir(analysis_dir)):
            if name.endswith(".json") and name not in raw_names:
                candidates.append(f"{ANALYSIS_DIR_STR}/dosai/{name}")
    candidates.extend(name for name in _dosai_report_names(tool_types) if "/" not in name)
    for relative in candidates:
        data = load(relative)
        if data is not None:
            return data, relative
    return None, ""


def _bom_data_for_tool(bom_files, tool, fail_on_error):
    """The parsed BOM document whose components the tool's records are
    reconciled against: the BOM whose name names one of the tool's project
    types, else the first BOM of the scan."""
    from custom_json_diff.lib.utils import json_load as _json_load

    chosen = None
    for path in bom_files or []:
        lowered = os.path.basename(str(path)).lower()
        if any(f"-{t}" in lowered or lowered.startswith(f"sbom-{t}") for t in tool.project_types):
            chosen = path
            break
    if chosen is None:
        chosen = next(iter(bom_files or []), None)
    if not chosen:
        return {}
    try:
        return _json_load(chosen, log=LOG) or {}
    except Exception as e:  # noqa: BLE001 - the scan degrades, it does not crash
        if fail_on_error:
            raise ScanFailureError(f"Could not read the BOM {chosen} for {tool.name}: {e}") from e
        LOG.warning("Could not read the BOM %s for %s: %s", chosen, tool.name, e)
        return {}


def _documents_of_report(bom_dir, bom_files, tool) -> Tuple[str, ...]:
    """The BOM documents of the project the one report of ``tool`` in a BOM
    directory is about: those a scan of a single project writes beside it. In
    a directory with other names, the only BOM is the project's."""
    names = {
        f"sbom-{stage}{name}.cdx.json"
        for stage in ("", "prebuild-", "build-", "postbuild-")
        for name in tool.project_types
    }
    top = os.path.realpath(bom_dir)
    documents = [os.path.realpath(path) for path in bom_files or []]
    written = [
        path
        for path in documents
        if os.path.dirname(path) == top and os.path.basename(path) in names
    ]
    return tuple(written or (documents if len(documents) == 1 else ()))


def discover_reachability_reports(
    bom_dir: str,
    project_types: List[str],
    options: Optional[Dict] = None,
    bom_files: Optional[List[str]] = None,
    source_root: Optional[str] = None,
    projects: Optional[List[ProjectRootResult]] = None,
    scan_root: Optional[str] = None,
) -> Dict[str, AdapterResult]:
    """Run every language tool's adapter over the raw report a BOM directory
    holds, keyed by tool name.

    ``projects`` are the projects a per-project scan of the directory ran
    (from its ``depscan-projects.json``), each with its directory spelled
    below ``scan_root``. A tool whose type ran per project reads each
    project's own report (the one cdxgen persisted at
    ``<type>-<name>-semantics.slices.json``), spells its paths from the
    project's directory, and merges the projects' records.

    ``source_root`` is the scanned source directory when the scan knows one;
    the adapters make the reports' file paths relative to it, and to the
    root a report states itself.

    A BOM-directory scan runs no tool: the analysis ran when the data was
    generated, and the adapters read the reports the directory carries. A
    tool whose report is not there is not assessed with the reason, naming
    what was looked for, or the doctor's reason when it explains why no
    report can be on this machine. Reachability off leaves the map empty.
    """
    from depscan.lib.config import UNIVERSAL_SCAN_TYPE

    if not bom_dir or not os.path.isdir(bom_dir) or not options:
        return {}
    if options.get("reachability_analyzer") == "off":
        return {}
    types = list(project_types or [])
    aggregate = any(t in ("bom", UNIVERSAL_SCAN_TYPE) for t in types)
    fail_on_error = bool(options.get("fail_on_error"))
    results: Dict[str, AdapterResult] = {}
    for tool in _REACHABILITY_TOOLS:
        tool_types = [t for t in types if t in tool.project_types]
        if not (aggregate or tool_types):
            continue
        tool_projects = [
            project
            for project in projects or []
            if project.success and project.project_type in tool.project_types
        ]
        if tool_projects:
            results[tool.name] = _discover_project_reports(
                bom_dir, tool, tool_projects, bom_files, options, fail_on_error, scan_root
            )
            continue
        if tool.name == "dosai":
            report, source = _find_dosai_report(bom_dir, tool_types, fail_on_error)
        else:
            report, source = _find_named_report(bom_dir, tool, tool_types, fail_on_error)
        if report is None:
            reason = _capability_unavailable_reason(tool.name, options)
            if not reason:
                reason = (
                    f"no {tool.name} report was found in the BOM directory "
                    f"(looked for {', '.join(tool.report_names(tool_types))})"
                )
            results[tool.name] = not_assessed(reason)
            # The manifest records every analyzer either way. The console
            # warns only when the tool applies: the scan names its language,
            # or a BOM in the directory carries its purl type. A Python
            # project's BOM directory has nothing for golem to read, and
            # saying so on every scan is noise.
            applies = bool(tool_types) or bool(
                tool.purl_type
                and any(_bom_carries_purl_type(f, tool.purl_type) for f in bom_files or [])
            )
            log = LOG.warning if applies else LOG.debug
            log("%s reachability was not assessed: %s", tool.name, reason)
            continue
        bom_data = _bom_data_for_tool(bom_files, tool, fail_on_error)
        results[tool.name] = result = _extract_report_records(
            tool, report, source, bom_data, options, fail_on_error, source_root=source_root
        )
        result.go_builds = [
            dataclass_replace(build, bom_files=_documents_of_report(bom_dir, bom_files, tool))
            for build in result.go_builds
        ]
        LOG.debug(
            "%s reachability: the adapter built %d records from %s",
            tool.name,
            len(results[tool.name].records),
            source,
        )
    return results


def _discover_project_reports(
    bom_dir, tool, projects, bom_files, options, fail_on_error, scan_root
) -> AdapterResult:
    """One tool's records over the reports the projects of a per-project scan
    left in a BOM directory, merged the way the scan merged them."""
    per_root: List[Tuple[ProjectRootResult, Dict[str, AdapterResult]]] = []
    for project in projects:
        stem = f"{project.project_type}-{project.safe_name}"
        # The current layout keeps the project's report in the project's
        # own directories (``slices/<type>/<token>/``, or
        # ``analysis/<tool>/<type>/<token>/`` for a direct run); the earlier
        # layout named the file after the project at the top of the
        # directory, and those names are looked at next. The read creates
        # nothing in the directory.
        project_types = [str(project.project_type or "")]

        def find(types, **where):
            if tool.name == "dosai":
                return _find_dosai_report(bom_dir, types, fail_on_error, **where)
            return _find_named_report(bom_dir, tool, types, fail_on_error, **where)

        report, source = find(
            project_types, token=project.safe_name, legacy=False, unit=project.unit
        )
        if report is None and not project.unit:
            report, source = find([stem], layout=False)
        if report is None:
            result = not_assessed(
                f"no {tool.name} report was found for the project (looked for "
                f"slices/{project.project_type}/{project.safe_name}/semantics.slices.json "
                f"and {stem}-semantics.slices.json)"
            )
        else:
            own = [path for path in project.bom_files if os.path.isfile(path)]
            bom_data = _bom_data_for_tool(own or bom_files, tool, fail_on_error)
            result = _extract_report_records(
                tool,
                report,
                source,
                bom_data,
                {**options, "scan_root": scan_root},
                fail_on_error,
                source_root=project.root,
                evinse_index=_evinse_index_for_bom(
                    own[0] if own else None, source_root=project.root, scan_root=scan_root
                ),
            )
        per_root.append((project, {tool.name: result}))
    return _merge_root_adapter_results(per_root)[tool.name]


def _capability_unavailable_reason(analyzer: str, options: Dict) -> Optional[str]:
    """Why an analyzer's capability cannot run here, from the doctor report.

    ``options`` carries the report the scan collected once at setup. Without
    it the check cannot answer, which reads as available: the step then
    behaves exactly as before this lookup existed.
    """
    from depscan.lib import doctor as doctor_lib

    report = options.get("doctor_report")
    if report is None:
        return None
    capability = doctor_lib.ANALYZER_CAPABILITIES.get(analyzer)
    if capability is None:
        return None
    return doctor_lib.capability_unavailable_reason(
        capability, report.tools_by_name(), report.data
    )


def run_rusi_reachability(
    bom_file: str,
    src_dir: str,
    options: Optional[Dict] = None,
    evinse_index=None,
) -> Optional[AdapterResult]:
    """Run rusi for a Rust project and hand its raw report to the adapter.

    Returns None unless the project is Rust AND reachability is on. Gracefully
    degrades when the rusi binary is missing (a not-assessed result with the
    reason, never raises) so non-Rust and binary-less environments are
    unaffected.
    """
    return _run_reachability_tool(bom_file, src_dir, options, RUSI_TOOL, evinse_index)


def run_golem_reachability(
    bom_file: str,
    src_dir: str,
    options: Optional[Dict] = None,
    evinse_index=None,
) -> Optional[AdapterResult]:
    """Run golem for a Go project and hand its raw report to the adapter.

    Returns None unless the project is Go AND reachability is on. Gracefully
    degrades when the golem binary or Go toolchain is missing (a not-assessed
    result with the reason, never raises) so non-Go and binary-less
    environments are unaffected.
    """
    return _run_reachability_tool(bom_file, src_dir, options, GOLEM_TOOL, evinse_index)


def run_kosi_reachability(
    bom_file: str,
    src_dir: str,
    options: Optional[Dict] = None,
    evinse_index=None,
) -> Optional[AdapterResult]:
    """Run kosi for a Kotlin project and hand its raw report to the adapter.

    Returns None unless the project is Kotlin AND reachability is on.
    Gracefully degrades when the kosi binary is missing (a not-assessed
    result with the reason, never raises) so non-Kotlin and binary-less
    environments are unaffected.
    """
    return _run_reachability_tool(bom_file, src_dir, options, KOSI_TOOL, evinse_index)


def run_dosai_reachability(
    bom_file: str,
    src_dir: str,
    options: Optional[Dict] = None,
    evinse_index=None,
) -> Optional[AdapterResult]:
    """Run dosai for a .NET project and hand its raw report to the adapter.

    Returns None unless the project is .NET AND reachability is on. Gracefully
    degrades when the dosai binary or .NET runtime is missing (a not-assessed
    result with the reason, never raises) so non-.NET and binary-less
    environments are unaffected. The PRIMARY path consumes the cdxgen-persisted
    combined report; the direct-spawn fallback assembles one from the two raw
    artifacts it leaves under ``analysis/dosai/``.
    """
    return _run_reachability_tool(bom_file, src_dir, options, DOSAI_TOOL, evinse_index)


def _reachability_runners() -> Dict[str, Callable]:
    """The run helper of every reachability tool, keyed by name, in the order
    the BOM step runs them. Built at call time so the helpers are looked up
    as they are now, which is what tests and callers that replace one of
    them rely on."""
    return {
        "rusi": run_rusi_reachability,
        "golem": run_golem_reachability,
        "kosi": run_kosi_reachability,
        "dosai": run_dosai_reachability,
    }


def blint_reviews_requested(options: Optional[Dict]) -> bool:
    """Whether the scan asked for blint's security review of the binaries.

    The binary check (``--checks binary``, which sets the binary-analysis
    technique), a binary or apk project type and an explicit blint BOM engine
    all ask for it. The post-build BOM that lifecycle analysis adds does not:
    it is a side input to a source scan, not a request to review binaries.
    """
    options = options or {}
    project_types = options.get("project_type") or []
    return bool(
        options.get("bom_engine") == "BlintGenerator"
        or "binary-analysis" in (options.get("techniques") or [])
        or any(t in ("binary", "apk") for t in project_types)
    )


def _run_blint_review(bom_file: str, src_dir: str, options: Dict) -> List[str]:
    """Run blint's security and capability review and keep its reports.

    The review writes ``findings.json``, ``reviews.json`` and
    ``analysis-coverage.json`` under ``analysis/blint/`` beside the BOM,
    which is where the blint evidence adapter reads them, so the review's
    findings reach the evidence store and ``depscan.findings.json``.
    dep-scan drives the review itself rather than leaving it to the BOM
    generator, so the cdxgen path of a source scan and the blint path of a
    binary target share one step whose outcome the scan can record. A
    failure never raises; its reason comes back for the manifest.

    Returns the reasons the review did not assess, empty when it ran.
    """
    from xbom_lib.blint import run_blint_reviews

    reports_dir = (options or {}).get("reports_dir")
    if reports_dir and os.path.isdir(str(reports_dir)):
        review_dir = analysis_producer_dir(
            str(reports_dir),
            "blint",
            _options_project_type(options),
            options.get("project_token"),
            options.get("project_unit"),
        )
    else:
        review_dir = analysis_report_dir(os.path.dirname(os.path.abspath(bom_file)), "blint")
        subdir = (options or {}).get("analysis_subdir")
        if subdir:
            review_dir = os.path.join(review_dir, str(subdir))
    targets = blint_targets(src_dir, options)
    if not targets:
        LOG.warning("The blint review has no target: every path matches an --exclude pattern.")
        return []
    with tool_activity("blint", _project_label(src_dir)):
        review = run_blint_reviews(
            targets,
            review_dir,
            **_accepted_exclude_argument(run_blint_reviews, options),
            memory_safety=bool(options.get("memory_safety")),
            min_confidence=str(options.get("memory_safety_min_confidence") or "medium"),
        )
    if review.success:
        # A memory-safety mode the installed blint cannot run is not a
        # failure of the review: its findings were read, and the
        # memory-safety stage states the analysis it could not make.
        return []
    LOG.warning(
        "The blint review failed, so its findings are missing from this scan. "
        "Rerun with --debug to see blint's output."
    )
    LOG.debug("%s", review.command_output)
    return [review.command_output or "the blint review failed without a reason"]


def blint_targets(src_dir: str, options: Optional[Dict]) -> List[str]:
    """The paths dep-scan hands blint for a comma-separated ``src_dir``.

    With ``--exclude`` patterns in the cdxgen arguments, each directory is
    replaced by the directories and files that together cover everything
    the patterns keep, so blint's own walk never reaches an excluded tree
    (see :func:`depscan.lib.exclusions.kept_targets`). Without patterns the
    entries come back unchanged. An empty list means nothing is left.
    """
    entries = [entry for entry in src_dir.split(",") if entry]
    exclusions = ExclusionSet.from_options(options)
    if not exclusions:
        return entries
    targets: List[str] = []
    for entry in entries:
        if os.path.isdir(entry):
            targets.extend(kept_targets(entry, exclusions, _blint_ignored_dirs()))
        else:
            targets.append(entry)
    return targets


def _blint_ignored_dirs() -> Tuple[str, ...]:
    """The directory names blint never enters, lower-cased as blint compares
    them; empty when blint is not installed."""
    try:
        from blint.config import ignore_directories
    except ImportError:
        return ()
    return tuple(ignore_directories)


def create_blint_bom(
    bom_file: str,
    src_dir: str = ".",
    options: Optional[Dict] = None,
    targets: Optional[List[str]] = None,
) -> bool:
    """
    Method to create BOM file by using blint

    :param bom_file: BOM file
    :param src_dir: Source directory
    :param options: Additional options for generating the BOM file.
    :param targets: The paths to inventory, as :func:`blint_targets` returns
        them; computed from ``src_dir`` and the ``--exclude`` patterns when
        not given.
    :returns: True if the bom was generated successfully. False otherwise.
    """
    if options is None:
        options = {}
    reachability_analyzer = options.get("reachability_analyzer")
    # The side effect is that we will almost always run blint in deep mode
    if reachability_analyzer != "off" and not options.get("deep"):
        options["deep"] = True
    generator_options = dict(options)
    if targets is None:
        targets = blint_targets(src_dir, options)
    if not targets:
        LOG.warning("The blint BOM has no target: every path matches an --exclude pattern.")
        return False
    # The target list rides along as a list too, so a path with a comma in
    # it survives; the patterns are for a blint that filters its own walk.
    generator_options["blint_targets"] = list(targets)
    generator_options["exclude_patterns"] = list(ExclusionSet.from_options(options).patterns)
    blint_lib = _blint_generator_class()(
        ",".join(targets), bom_file, logger=LOG, options=generator_options
    )
    with tool_activity("blint", _project_label(src_dir)):
        bom_result = blint_lib.generate()
        if not bom_result.success:
            # The caller records the missing document: the scan's error line
            # for a blint BOM, the post-build stage's reason for a lifecycle run.
            LOG.debug("The blint invocation was unsuccessful.")
        return bom_result.success and os.path.exists(bom_file)


def create_lifecycle_boms(cdxgen_lib, src_dir, options) -> BomResult:
    """
    Method to create multiple BOM files for each lifecycle

    :param cdxgen_lib: cdxgen library to use
    :param src_dir: Source directory
    :param options: Additional options for generating the BOM files
    :returns: A :class:`BomResult` listing the per-stage documents written. Its
        ``primary`` is always None: a lifecycle run produces per-stage
        documents, not one BOM representing the project.
    """
    lifecycles = options.get("lifecycles", []) or []
    if lifecycles:
        LOG.warning(
            "Ignoring the `lifecycles` argument, as it is not required for lifecycle analysis."
        )
    # Every stage document actually written, in the order produced.
    written_bom_files = []
    extractor_failures: List[str] = []
    not_assessed: List[str] = []
    introspection_gate_missed: List[str] = []
    prebuild_bom_file = options.get("prebuild_bom_file")
    build_bom_file = options.get("build_bom_file")
    postbuild_bom_file = options.get("postbuild_bom_file")
    container_bom_file = options.get("container_bom_file")
    reachability_analyzer = options.get("reachability_analyzer")
    # What each stage left unassessed, as the console reports it: one line per
    # distinct problem naming every stage it hit, logged once the stages ran.
    # ``not_assessed`` keeps the per-stage reasons for the manifest.
    stage_problems: Dict[str, List[str]] = {}

    def note_problem(stage: str, problem: str) -> None:
        stages = stage_problems.setdefault(problem, [])
        if stage not in stages:
            stages.append(stage)

    # The documents as an earlier scan of the directory left them, and how
    # each failed source stage ended.
    stamps = {
        path: _document_stamp(path)
        for path in (prebuild_bom_file, build_bom_file, container_bom_file)
        if path
    }
    failed_stages: Dict[str, str] = {}
    kosi_failures: List[str] = []

    def stage_usable(bom_result, stage_file, stage) -> bool:
        """Whether one lifecycle stage produced a document worth scanning.

        Exit status 4 still counts: the BOM and its introspection reports are
        written. Exit status 5 does not, because cdxgen only returns it under
        --fail-on-error; the failures are logged and kept in
        ``extractor_failures``. Reasons the stage's slice set is incomplete
        (an atom timeout) are kept in ``not_assessed``.
        """
        if not bom_result.success:
            _record_stage_failure(bom_result, stage_file, stage)
            return False
        extractor_failures.extend(_cdxgen_exit_verdict(bom_result, stage_file, stage))
        if getattr(bom_result, "returncode", None) == 4:
            introspection_gate_missed.append(stage_file)
        kosi_failures.extend(filter(None, [_kosi_failure(bom_result)]))
        for reason in _atom_not_assessed(bom_result):
            note_problem(stage, reason)
            if reason not in not_assessed:
                not_assessed.append(reason)
        if getattr(bom_result, "returncode", None) not in (
            None,
            0,
            *CDXGEN_PARTIAL_EXIT_CODES,
        ):
            _record_stage_failure(bom_result, stage_file, stage)
            return False
        if not os.path.exists(stage_file):
            reason = f"cdxgen reported success but the {stage} lifecycle BOM was not written"
            not_assessed.append(reason)
            failed_stages[stage] = "wrote no document"
            note_problem(stage, "cdxgen reported success but did not write the BOM")
            return False
        return True

    def _record_stage_failure(bom_result, stage_file, stage) -> None:
        """Keep why one lifecycle stage has no usable document.

        A stage that falls away (the scan continues on the other stages'
        documents) must leave a named trace, or the inventory reads as a
        whole: the reason carries the cdxgen exit status and the time budget
        that was in effect, like the single-document path's failure reason.
        """
        written = _written_since(stage_file, stamps.get(stage_file))
        reason = _cdxgen_failure_reason(bom_result, f"{stage} lifecycle", written)
        not_assessed.append(reason)
        failed_stages[stage] = _cdxgen_status(bom_result)
        note_problem(
            stage,
            f"cdxgen {_cdxgen_status(bom_result)}, "
            + (
                "so the document it wrote may be invalid or incomplete. "
                if written
                else "so no document was written. "
            )
            + _cdxgen_failure_hint(),
        )

    with tool_activity("cdxgen", _project_label(src_dir)) as status:
        # Start with build BOM generation.
        # This would help atom compute reachable slices from a build perspective without getting confused
        # about the pre-build state.
        status.output(f"Generating build BOM for '{src_dir}' with cdxgen.")
        coptions = {**options, "deep": "true", "lifecycles": ["build"]}
        # We must also run it under research profile to help the reachability analyzer
        # This logic could get refactored in the future
        if reachability_analyzer != "off" and options.get("profile") != "research":
            coptions["profile"] = "research"
        bom_result = cdxgen_lib(src_dir, build_bom_file, logger=LOG, options=coptions).generate()
        if not stage_usable(bom_result, build_bom_file, "build"):
            if options.get("fail_on_error"):
                # Falling back to the pre-build stage silently downgrades the
                # lifecycle result, which is exactly what the flag forbids.
                raise ScanFailureError(
                    "The cdxgen invocation failed for the build lifecycle BOM and "
                    "--fail-on-error is set."
                )
            LOG.debug("The cdxgen invocation was unsuccessful. Trying pre-build lifecycle.")
            LOG.debug(bom_result.command_output)
        else:
            written_bom_files.append(build_bom_file)
        # pre-build
        status.output(f"Now generating pre-build BOM for '{src_dir}' with cdxgen.")
        coptions = {**options, "deep": "false", "lifecycles": ["pre-build"]}
        if build_bom_file in written_bom_files and options.get("profile") == "research":
            # The build stage has run the source analyzers already. The same
            # run again takes as long, writes the same slices once more and
            # adds nothing, because reachability reads the build BOM.
            coptions.update(profile="generic", slices=False, include_crypto=False)
        bom_result = cdxgen_lib(
            src_dir, prebuild_bom_file, logger=LOG, options=coptions
        ).generate()
        if not stage_usable(bom_result, prebuild_bom_file, "pre-build"):
            LOG.debug("The cdxgen invocation was unsuccessful. Trying the build lifecycle.")
            LOG.debug(bom_result.command_output)
        else:
            written_bom_files.append(prebuild_bom_file)
        # container bom. For this we need the image name.
        container_image_name = os.getenv("DEPSCAN_SOURCE_IMAGE") or options.get("source_image")
        if container_image_name:
            status.output(f"Generating container BOM for '{src_dir}' with cdxgen.")
            # Not deep and without slices: a deep oci run makes atom parse
            # every source file of every package installed in the image,
            # which ran for over an hour on dep-scan's own image and timed
            # out with no container BOM at all. Reachability reads the
            # source stage's slices, never the image's, and the image's
            # packages are listed without the deep pass.
            coptions = {
                **options,
                "deep": "false",
                "slices": False,
                "project_type": ["oci"],
            }
            if container_image_name == src_dir:
                LOG.info(
                    "Set the environment variable DEPSCAN_SOURCE_IMAGE to the name of the container image to include its components."
                )
            bom_result = cdxgen_lib(
                container_image_name, container_bom_file, logger=LOG, options=coptions
            ).generate()
            if not stage_usable(bom_result, container_bom_file, "container"):
                # The container stage's not-assessed line is the warning.
                LOG.debug(
                    "No container BOM was generated for the image %s, so its "
                    "packages are missing from this scan.",
                    container_image_name,
                )
                LOG.debug(bom_result.command_output)
            else:
                written_bom_files.append(container_bom_file)
        else:
            LOG.debug(
                "Set the environment variable DEPSCAN_SOURCE_IMAGE to the name of the container image to include its components."
            )
        status.output("Preparing blint for post-build BOM generation.")
    for problem, stages in stage_problems.items():
        LOG.warning(
            "Not assessed (%s lifecycle %s): %s",
            " and ".join(stages),
            "BOM" if len(stages) == 1 else "BOMs",
            problem,
        )
    # post-build BOM with blint
    coptions = {
        **options,
        "deep": False,
        "use_blintdb": False,
        "lifecycles": ["post-build"],
        # The earlier stages' documents are the source BOMs blint overlays
        # its component matching with: a package the build BOM names with
        # its package version upgrades the assembly's identity to the one
        # the advisories use. Only the documents that exist are named.
        "src_dir_boms": [
            path for path in (prebuild_bom_file, build_bom_file) if path and os.path.isfile(path)
        ],
    }
    # What if the build directory is different to the source
    build_dir = os.getenv("DEPSCAN_BUILD_DIR") or options.get("build_dir") or src_dir
    res = create_blint_bom(postbuild_bom_file, build_dir, options=coptions)
    review_not_assessed: List[str] = []
    if not res or not os.path.exists(postbuild_bom_file):
        reason = (
            "the post-build lifecycle BOM was not generated; the blint invocation "
            "was unsuccessful. Try building this project prior to invoking depscan, "
            "or check that it generates binary artefacts"
        )
        not_assessed.append(reason)
        LOG.debug(
            "The blint invocation was unsuccessful. Try building this project prior to invoking depscan. Alternatively, check if this project generates binary artefacts."
        )
    else:
        written_bom_files.append(postbuild_bom_file)
        if blint_reviews_requested(options):
            # The binary check on a lifecycle scan reviews the built
            # artefacts beside the post-build document they went into.
            review_not_assessed = _run_blint_review(postbuild_bom_file, build_dir, options)
    any_success = bool(written_bom_files)
    inventory_failure = None
    if "build" in failed_stages and "pre-build" in failed_stages:
        # The post-build and container documents list what they find in
        # binaries and images, not what the project declares.
        endings = " and ".join(
            dict.fromkeys(failed_stages[stage] for stage in ("build", "pre-build"))
        )
        inventory_failure = f"cdxgen {endings} for the build and pre-build BOMs"
    # Each language tool whose project types select it runs once against the
    # source; its raw report goes to the evidence adapter, whose result rides
    # back to the enrichment stage on the BOM result.
    adapter_results: Dict[str, AdapterResult] = {}
    if any_success:
        lifecycle_index = _evinse_index_for_bom(build_bom_file, source_root=src_dir)
        for name, runner in _reachability_runners().items():
            result = runner(build_bom_file, src_dir, options=options, evinse_index=lifecycle_index)
            if result is not None:
                adapter_results[name] = result
        for reason in _state_kosi_failure(adapter_results, next(iter(kosi_failures), None)):
            LOG.warning("Not assessed: %s", reason)
            not_assessed.append(reason)
    # `primary` stays None: no single one of these documents represents the
    # project, so nothing downstream may treat one as "the" BOM.
    return BomResult(
        success=any_success,
        bom_files=written_bom_files,
        extractor_failures=extractor_failures,
        not_assessed=not_assessed,
        adapter_results=adapter_results,
        introspection_gate_missed=introspection_gate_missed,
        failure_reason=(
            f"{inventory_failure}. {_cdxgen_failure_hint()}"
            if inventory_failure and not any_success
            else None
        ),
        inventory_failure=inventory_failure,
        review_not_assessed=review_not_assessed,
    )


def create_empty_vdr(pkg_list, ds_version):
    components = pkg_list or []
    bom_data = update_tools_metadata(None, None, ds_version)
    return {**bom_data, "components": components}


def update_tools_metadata(tools, bom_data, ds_version):
    """
    Helper function to add depscan information as metadata
    :param tools: Tools section of the SBOM
    :param bom_data: SBOM data
    :param ds_version: depscan version
    :return: None
    """
    if not bom_data:
        now_utc = datetime.now(timezone.utc)
        bom_data = {
            "bomFormat": "CycloneDX",
            # A VDR without a source BOM starts here, at the CycloneDX
            # version dep-scan writes. A VDR built on a source BOM takes
            # the same version from the VDR stage, which accepts 1.x
            # sources only.
            "specVersion": DEFAULT_SPEC_VERSION,
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
        }
    components = tools.get("components", []) if tools else []
    needs_ds_component = len([c for c in components if c.get("name") == "owasp-depscan"]) == 0
    if needs_ds_component:
        ds_purl = f"pkg:pypi/owasp-depscan@{ds_version}"
        components.append(
            {
                "type": "application",
                "name": "owasp-depscan",
                "version": ds_version,
                "purl": ds_purl,
                "bom-ref": ds_purl,
            }
        )
    # A source BOM may have no metadata block at all; CycloneDX makes it
    # optional.
    metadata = bom_data.get("metadata")
    if not isinstance(metadata, dict):
        metadata = bom_data["metadata"] = {}
    metadata["tools"] = {"components": components}
    return bom_data


def export_bom(bom_data, ds_version, pkg_vulnerabilities, vdr_file, component_gaps=None):
    """
    Exports the Bill of Materials (BOM) data along with package vulnerabilities
    to a Vulnerability Data Report (VDR) file.

    :param bom_data: SBOM data
    :param ds_version: depscan version
    :param pkg_vulnerabilities: Package vulnerabilities
    :param vdr_file: VDR file path
    :param component_gaps: BOM purl to reason token of the components the
        vulnerability database could not check; each is marked with a
        component property, because it has no vulnerability entry to say so
    """
    # Add depscan information as metadata
    metadata = bom_data.get("metadata", {})
    tools = metadata.get("tools", {})
    bom_version = str(bom_data.get("version", 0))
    # Update the version
    if bom_version.isdigit():
        bom_data["version"] = int(bom_version) + 1
    # Update the tools section
    if isinstance(tools, dict):
        bom_data = update_tools_metadata(tools, bom_data, ds_version)
    bom_data = trim_vdr_bom_data(bom_data)
    if component_gaps:
        from analysis_lib.findings.vdr_write import annotate_unchecked_components

        annotate_unchecked_components(bom_data, component_gaps)
    bom_data["vulnerabilities"] = [
        _with_rfc3339_dates(vuln) if isinstance(vuln, dict) else vuln
        for vuln in pkg_vulnerabilities or []
    ]
    from analysis_lib.findings.vdr_write import annotate_component_identities

    annotate_component_identities(bom_data, bom_data["vulnerabilities"])
    json_dump(
        vdr_file,
        bom_data,
        compact=True,
        error_msg=f"Unable to generate VDR file at {vdr_file}",
    )


#: The date-time fields of a CycloneDX vulnerability, and of its analysis.
_VULN_DATE_FIELDS = ("created", "published", "updated", "rejected")
_ANALYSIS_DATE_FIELDS = ("firstIssued", "lastUpdated")


def to_rfc3339(value):
    """A CycloneDX ``date-time`` string for ``value``, or None.

    CycloneDX date-times are RFC 3339 and carry a timezone. The vulnerability
    database stores naive UTC times ("2021-09-02T17:16:46"), so a value
    without an offset is read as UTC and written with a ``Z``. A value that
    is empty or cannot be read as a date returns None, and the caller drops
    the field rather than write a document that fails its own schema.
    """
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    if parsed.utcoffset() == timezone.utc.utcoffset(None):
        return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return parsed.isoformat(timespec="seconds")


def _with_rfc3339_dates(vuln):
    """The vulnerability with every date-time field in RFC 3339 form."""
    for key in _VULN_DATE_FIELDS:
        if key in vuln:
            converted = to_rfc3339(vuln[key])
            if converted:
                vuln[key] = converted
            else:
                del vuln[key]
    analysis = vuln.get("analysis")
    if isinstance(analysis, dict):
        for key in _ANALYSIS_DATE_FIELDS:
            if key in analysis:
                converted = to_rfc3339(analysis[key])
                if converted:
                    analysis[key] = converted
                else:
                    del analysis[key]
    return vuln


def trim_vdr_bom_data(bom_data):
    components = bom_data.get("components")
    if not components:
        return bom_data
    metadata = bom_data.get("metadata")
    if metadata and metadata.get("properties"):
        del metadata["properties"]
        bom_data["metadata"] = metadata
    new_components = {}
    component_identities = defaultdict(list)
    for comp in components:
        identity_evidences = comp.get("evidence", {}).get("identity", []) or []
        if isinstance(identity_evidences, dict):
            identity_evidences = [identity_evidences]
        for p in (
            "properties",
            "signature",
            "url",
            "vendor",
            "licenses",  # We need a better logic to retain licenses here
        ):
            if comp.get(p) is not None:
                del comp[p]
        ref = comp.get("bom-ref") or comp.get("purl")
        # This is an error condition really
        if not ref:
            continue
        component_identities[ref] += identity_evidences
        if not new_components.get(ref):
            new_components[ref] = comp
    vdr_components = []
    for ref, comp in new_components.items():
        identity_evidences = component_identities[ref]
        comp["evidence"] = {"identity": identity_evidences}
        vdr_components.append(comp)
    bom_data["components"] = vdr_components
    for p in (
        "annotations",
        "signature",
    ):
        if bom_data.get(p):
            del bom_data[p]
    return bom_data


def annotate_vdr(vdr_file, txt_report_file):
    if (
        not vdr_file
        or not txt_report_file
        or not os.path.exists(vdr_file)
        or not os.path.exists(txt_report_file)
    ):
        return
    vdr = json_load(vdr_file)
    metadata = vdr.get("metadata", {})
    # Some cyclonedx sbom don't containg tools.components
    if metadata and "components" in metadata.get("tools"):
        tools = metadata.get("tools", {}).get("components", {})
    else:
        tools = {}
    with open(txt_report_file, errors="ignore", encoding="utf-8") as txt_fp:
        report = txt_fp.read()
        annotations = vdr.get("annotations", []) or []
        depscan_annotation = {
            "subjects": [vdr.get("serialNumber")],
            "annotator": {"component": tools[-1] if len(tools) > 0 else {}},
            "timestamp": metadata.get("timestamp"),
            "text": report,
        }
        annotations.append(depscan_annotation)
    vdr["annotations"] = annotations
    json_dump(
        vdr_file,
        vdr,
        compact=True,
        error_msg=f"Unable to add annotations to the VDR file at {vdr_file}",
    )
