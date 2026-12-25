"""The ``depscan scan`` verb and the shared scan option parser.

:func:`add_scan_options` registers every scan option on any parser: the scan
verb's own subparser and the ``config show`` subparser both use it. The
options keep the flag names, choices and help texts of the v6 parser in
``depscan/cli_options.py``, which stays the source of truth for what each
option means once it reaches the internal namespace.

Every option uses ``default=argparse.SUPPRESS`` so the parsed namespace
carries only what the caller actually passed; the internal namespace is built
later from the v6 parser's defaults, the TOML file and the environment, and
the explicitly passed options are applied on top of it. Only ``--format`` and
the positional ``targets`` carry real defaults.

Two dests differ from the v6 names on purpose: ``--bom-profile`` (the cdxgen
BOM profile v6 called ``--profile``) lands on ``bom_profile`` because
``--profile`` now names the scan profile, and ``--exclude-type`` lands on
``exclude_types`` (repeatable) so it maps straight onto the internal option.

:func:`scan_namespace` builds the internal namespace from a parsed command
line, and :func:`run` drives the scans: one per target, with the target kind
detected (or forced), the requested checks gated against one doctor report
before any scan work, and in json format the ``{"scans": [...]}`` object on
stdout, one entry per given target with its ``target`` and ``kind``.
"""

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from analysis_lib.config import SUPPORTED_BOM_PROFILES
from xbom_lib.internal_packages import InternalPatternError

from depscan import api
from depscan.cli_options import build_parser
from depscan.commands import checks as checks_table
from depscan.commands.output import (
    stdout_on_stderr,
    EXIT_FAILURE,
    EXIT_REQUIREMENT_NOT_MET,
    EXIT_USAGE,
    json_path,
    print_error_document,
)
from depscan.commands.targets import FORCE_TARGET_KINDS, detect_kind
from depscan.lib import decisions as decisions_lib
from depscan.lib import doctor as doctor_lib
from depscan.lib import internal_settings, tomlparse
from depscan.lib.logger import LOG
from depscan.lib.tomlparse import ListOption

#: The scan profiles, as the ``--profile`` help lists them.
PROFILE_NAMES = checks_table.PROFILE_NAMES

#: Dests of the scan parse that never map onto an internal option.
_NOT_INTERNAL_DESTS = (
    "verb",
    "subcommand",
    "targets",
    "target_kind",
    "checks",
    "profile",
    "format",
    "decisions",
    "baseline",
    "fail_on",
    "vex",
)

#: The scan flag whose dest differs from the internal option it sets: v6's
#: ``--profile`` (the cdxgen BOM profile) is v7's ``--bom-profile``.
_SCAN_TO_INTERNAL_DESTS = {"bom_profile": "profile"}

#: The project type each target kind forces when the user passed no ``-t``.
_TARGET_PROJECT_TYPES = {"container": "docker", "binary": "binary", "android": "apk"}

#: The characters a multi-target directory name replaces.
_DIRECTORY_NAME_SEPARATORS = re.compile(r"[/\\:@]")


def add_scan_options(parser: argparse.ArgumentParser) -> None:
    """Add every scan option to ``parser``."""
    _add_target_options(parser)
    _add_output_options(parser)
    _add_document_options(parser)
    _add_decisions_options(parser)
    _add_bom_generation_options(parser)
    _add_cdxgen_options(parser)
    _add_analyzer_options(parser)
    _add_memory_safety_options(parser)
    _add_search_options(parser)
    _add_filter_options(parser)
    add_vdb_options(parser)
    _add_render_options(parser)


def _add_decisions_options(parser: argparse.ArgumentParser) -> None:
    """The decisions file options: triage, baseline and gate for one run.

    ``--decisions`` names the file the scan applies; without it the scanned
    directory's own ``.depscan/decisions.toml`` applies to a directory
    target, and a non-directory target reads a file only when one is named.
    The grammar of ``--fail-on`` is the file's selector grammar, so a CI
    line and the file are one language.
    """
    parser.add_argument(
        "--decisions",
        default=argparse.SUPPRESS,
        help="Path to the decisions file (.depscan/decisions.toml) holding "
        "triage decisions, the baseline and the gate expectations. Default: "
        "DEPSCAN_DECISIONS, then the [scan] decisions key of the "
        "configuration file (--config) or the user's, then the scanned "
        "directory's own .depscan/decisions.toml when the target is a "
        "directory.",
    )
    parser.add_argument(
        "--baseline",
        default=argparse.SUPPRESS,
        help="Reference scan (a scan directory or a depscan.findings.json "
        "path, relative to the working directory) that marks every finding "
        "new or existing for this run, instead of the [baseline] the "
        "decisions file names.",
    )
    parser.add_argument(
        "--fail-on",
        action="append",
        dest="fail_on",
        default=argparse.SUPPRESS,
        metavar="SELECTORS",
        help="Gate for one run, as key=value selector pairs joined by "
        'commas, for example "category=vulnerability,reach=reached". Each '
        "occurrence is an expectation with action fail; list selectors take ids joined "
        'by "|", as in rule=CVE-1|CVE-2. Same grammar as the decisions '
        "file's [[expect]] entries.",
    )
    parser.add_argument(
        "--vex",
        action="append",
        default=argparse.SUPPRESS,
        metavar="FILE",
        help="Load a CycloneDX VEX or OpenVEX document as triage decisions "
        "that apply at once, with the document named as their author. "
        "Repeatable.",
    )


def _add_target_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "targets",
        nargs="*",
        default=[],
        metavar="target",
        help="What to scan: a source directory, git URL, container image "
        "reference, BOM file, BOM directory, purl or binary. The kind is "
        "detected; pass --target-kind to force one. Multiple targets run "
        "one scan each.",
    )
    parser.add_argument(
        "--target-kind",
        choices=FORCE_TARGET_KINDS,
        default=argparse.SUPPRESS,
        help="Force the kind of every target instead of detecting it. "
        "firmware is accepted only to be refused: it has no inventory path "
        "in this version.",
    )
    parser.add_argument(
        "--checks",
        default=argparse.SUPPRESS,
        metavar="CHECKS",
        help="Comma-separated list of checks to run: "
        + ", ".join(checks_table.check_names())
        + ". "
        "An explicit list defines the whole optional set; vulnerabilities "
        "always runs.",
    )
    parser.add_argument(
        "--profile",
        choices=PROFILE_NAMES,
        default=argparse.SUPPRESS,
        help="Scan profile: quick (vulnerabilities only), ci (vulnerabilities "
        "and reachability, no explanations, and a gate that fails on "
        "malware findings), research (license, semantic reachability, the "
        "crypto check and the supply-chain audit with cdxgen's research "
        "BOM profile), offline (no database download, no remote cdxgen). "
        "Explicit options win over the profile.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Guarantee no network access, on top of whatever --profile is "
        "chosen: no database download or freshness check, no registry "
        "lookups, cdxgen without installs or remote metadata, golem with "
        "GOPROXY=off, blintdb only if already present, and no remote image "
        "pulls or fetches. A requested check that needs the network is "
        "recorded as not assessed with the reason; a target that cannot be "
        "read without the network (a git URL, an image reference) stops the "
        "scan with an error, and so does an option that would reach the "
        "network (--cdxgen-server, --install-deps, the server and image BOM "
        "engines). The offline profile implies this.",
    )
    parser.add_argument(
        "--bom-profile",
        choices=SUPPORTED_BOM_PROFILES,
        dest="bom_profile",
        default=argparse.SUPPRESS,
        help="Profile to use while generating the BOM. For granular control, use "
        "the arguments --bom-engine, --vulnerability-analyzer, or --reachability-analyzer.",
    )
    parser.add_argument(
        "--exclude-type",
        action="append",
        dest="exclude_types",
        default=argparse.SUPPRESS,
        metavar="TYPE",
        help="Project type dropped from the detected list before any stage "
        "runs, so no inventory or scan runs for it (an excluded os or docker "
        "type stops the OS and container scans), and passed to cdxgen as a "
        "repeated --exclude-type argument so the BOM contents are filtered "
        "the same way. Repeatable; comma-separated values are accepted.",
    )


def _add_output_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="text for people, json for scripts (default: text)",
    )
    parser.add_argument(
        "--config",
        default=argparse.SUPPRESS,
        help="Path to the configuration file. Default: $PWD/.config/depscan.toml",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="no_banner",
        help="Do not display the logo and donation banner. Please make a donation to OWASP before using this argument.",
    )
    parser.add_argument(
        "-o",
        "--reports-dir",
        default=argparse.SUPPRESS,
        dest="reports_dir",
        help="Reports directory",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="enable_debug",
        help="Run depscan in debug mode.",
    )
    output_group = parser.add_mutually_exclusive_group(required=False)
    output_group.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="quiet",
        help="Makes depscan quiet.",
    )
    output_group.add_argument(
        "--explain",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="explain",
        help="Makes depscan to explain the various analysis. Useful for creating detailed reports.",
    )


def _add_document_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--csaf",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="csaf",
        help="Generate a OASIS CSAF VEX document",
    )
    parser.add_argument(
        "--csaf-version",
        default=argparse.SUPPRESS,
        choices=("2.0", "2.1"),
        dest="csaf_version",
        help="CSAF schema version to target (default: 2.1). CSAF 2.1 retains "
        "CVSS v4 scores; 2.0 drops them because the schema has no cvss_v4 slot.",
    )
    parser.add_argument(
        "--custom-data",
        default=argparse.SUPPRESS,
        dest="custom_data",
        help="Path to directory containing custom vulnerability data (JSON/YAML/TOML) to override/augment results.",
    )
    parser.add_argument(
        "--report-template",
        default=argparse.SUPPRESS,
        dest="report_template",
        help="Jinja template file used for rendering a custom report",
    )
    parser.add_argument(
        "--report-name",
        default=argparse.SUPPRESS,
        dest="report_name",
        help="Filename of the custom report written to the --reports-dir",
    )


def _add_bom_generation_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--lifecycle",
        choices=("pre-build", "build", "post-build"),
        action=ListOption,
        nargs="+",
        type=str,
        default=argparse.SUPPRESS,
        dest="lifecycles",
        help="Product lifecycle for the generated BOM. Multiple values allowed.",
    )
    parser.add_argument(
        "--technique",
        choices=(
            "auto",
            "source-code-analysis",
            "binary-analysis",
            "manifest-analysis",
            "hash-comparison",
            "instrumentation",
            "filename",
        ),
        action=ListOption,
        nargs="+",
        type=str,
        default=argparse.SUPPRESS,
        dest="techniques",
        help="Analysis technique to use for BOM generation. Multiple values allowed.",
    )
    engine_group = parser.add_mutually_exclusive_group(required=False)
    engine_group.add_argument(
        "--bom-engine",
        choices=(
            "auto",
            "CdxgenGenerator",
            "CdxgenServerGenerator",
            "CdxgenImageBasedGenerator",
            "BlintGenerator",
        ),
        default=argparse.SUPPRESS,
        dest="bom_engine",
        help="BOM generation engine to use. Defaults to automatic selection based on project type and lifecycle.",
    )
    engine_group.add_argument(
        "--vulnerability-analyzer",
        choices=(
            "auto",
            "VDRAnalyzer",
            "LifecycleAnalyzer",
        ),
        default=argparse.SUPPRESS,
        dest="vuln_analyzer",
        help="Vulnerability analyzer to use. Defaults to automatic selection based on bom_dir argument.",
    )
    parser.add_argument(
        "--reachability-analyzer",
        choices=(
            "off",
            "FrameworkReachability",
            "SemanticReachability",
        ),
        default=argparse.SUPPRESS,
        dest="reachability_analyzer",
        help="Reachability analyzer to use. Default FrameworkReachability.",
    )


def _add_memory_safety_options(parser: argparse.ArgumentParser) -> None:
    """The memory-safety analysis options; the internal parser carries the
    defaults, and an option passed here wins over both it and depscan.toml."""
    parser.add_argument(
        "--memory-safety-deps",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="memory_safety_deps",
        help="With the memory-safety check, also run atom memory-safety on the "
        "installed dependency directories that carry C or C++ sources, one budget "
        "per package. Nothing is installed to get here: the packages come from "
        "cdxgen's occurrence evidence, and a tree without installs reports its "
        "native dependencies as not assessed.",
    )
    parser.add_argument(
        "--memory-safety-min-confidence",
        choices=("high", "medium", "low"),
        default=argparse.SUPPRESS,
        dest="memory_safety_min_confidence",
        help="Drop memory-safety findings below this confidence (default: medium).",
    )
    parser.add_argument(
        "--memory-external-paths",
        default=argparse.SUPPRESS,
        dest="memory_external_paths",
        help="Regular expression of vendored input paths atom marks as external "
        "beside the directories the BOM already names (passed to atom as "
        "--external-paths).",
    )
    parser.add_argument(
        "--memory-api-config",
        default=argparse.SUPPRESS,
        dest="memory_api_config",
        help="Path to a memory-apis.json declaring in-house allocation and copy "
        "wrappers (passed to atom as --memory-api-config; its digest is recorded "
        "in the manifest).",
    )
    parser.add_argument(
        "--memory-api-profiles",
        default=argparse.SUPPRESS,
        dest="memory_api_profiles",
        help="Which declared memory-API library profiles the memory-safety overlay "
        "applies: auto selects per translation unit, none turns profiles off, or a "
        "comma list forces exactly those (default: auto).",
    )
    parser.add_argument(
        "--c-build-contexts",
        choices=("first", "all"),
        default=argparse.SUPPRESS,
        dest="c_build_contexts",
        help="With a compilation database that compiles one file more than once, "
        "analyse the first entry's build context (first, the default) or every "
        "distinct one (all, at a multiplied cost).",
    )
    parser.add_argument(
        "--memory-safety-configure",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="memory_safety_configure",
        help="Allow running CMake to export a compilation database when the project "
        "carries none. Off by default: the default scan never runs a configure step "
        "in the scanned project. Accepted from the command line and "
        "DEPSCAN_MEMORY_SAFETY_CONFIGURE only, never from a depscan.toml.",
    )


def _add_cdxgen_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--cdxgen-args",
        default=argparse.SUPPRESS,
        dest="cdxgen_args",
        help="Additional arguments to pass to cdxgen",
    )
    parser.add_argument(
        "--cdxgen-server",
        default=argparse.SUPPRESS,
        dest="cdxgen_server",
        help="cdxgen server url. Eg: http://cdxgen:9090",
    )


def _add_analyzer_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--exploitability-rules",
        default=argparse.SUPPRESS,
        dest="exploitability_rules",
        help="Path to a replacement exploitability rule table (YAML), validated "
        "against the depscan-exploitability-rules schema before the scan "
        "starts; an invalid file is a usage error. Default: the bundled "
        "table, analysis_lib/data/exploitability_rules.yaml.",
    )
    parser.add_argument(
        "--focus-rules",
        default=argparse.SUPPRESS,
        dest="focus_rules",
        help="Path to a replacement focus rule table (YAML), validated "
        "against the depscan-focus-rules schema before the scan starts; "
        "an invalid file is a usage error. Default: the bundled table, "
        "analysis_lib/data/focus_rules.yaml.",
    )
    parser.add_argument(
        "--focus-limit",
        type=int,
        default=argparse.SUPPRESS,
        dest="focus_limit",
        help="Maximum number of findings in the focus set (5 to 12; default "
        "10 or the limit set by the focus rule table).",
    )
    parser.add_argument(
        "--level",
        type=int,
        choices=(0, 1, 2, 3),
        default=argparse.SUPPRESS,
        dest="report_level",
        help="Console report detail level: 0 verdict only, 1 adds the focus set, "
        "remedy clusters and coverage panel (default), 2 restores the full "
        "per-category tables, 3 adds evidence ids and focus rule rows.",
    )


def add_internal_package_options(parser: argparse.ArgumentParser) -> None:
    """The options that name the organization's own packages."""
    parser.add_argument(
        "--internal-package-prefix",
        action=tomlparse.RepeatableOption,
        default=argparse.SUPPRESS,
        dest="internal_package_prefix",
        metavar="PATTERN",
        help="Package names that are internal, such as @acme/, pkg:maven/com.acme "
        "or acme-*. Repeat the option or separate patterns with commas. These add "
        "to CDXGEN_INTERNAL_PACKAGE_PREFIX and to depscan.toml.",
    )
    parser.add_argument(
        "--internal-package-prefix-file",
        action=tomlparse.RepeatableOption,
        default=argparse.SUPPRESS,
        dest="internal_package_prefix_file",
        metavar="FILE",
        help="File with one internal package pattern per line. Repeat the option "
        "for several files. These add to CDXGEN_INTERNAL_PACKAGE_PREFIX_FILE and "
        "to depscan.toml.",
    )


def _add_search_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--no-suggest",
        action="store_false",
        default=argparse.SUPPRESS,
        dest="suggest",
        help="Disable suggest mode",
    )
    parser.add_argument(
        "--fail-on-error",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="fail_on_error",
        help="Abort the scan with a non-zero exit code instead of silently degrading. "
        "Passed through to cdxgen so extractor failures fail BOM generation, and "
        "applied to blint, rusi, golem, and dosai failures, unreadable reachability "
        "reports, empty slices, and empty package lists.",
    )
    parser.add_argument(
        "--install-deps",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="install_deps",
        help="Let cdxgen run the package managers and build tools that install "
        "dependencies (npm install, dotnet restore). A scan reads the tree it "
        "scans without changing it by default: installs are off, and cdxgen's "
        "introspection report names the completeness that an install would "
        "have added.",
    )
    parser.add_argument(
        "--include-fixtures",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="include_fixtures",
        help="Scan the fixture projects the repositories hold: the projects "
        "under test, tests, __tests__, fixtures, testdata and *-repotest "
        "directories and under the test paths the repository's own pytest "
        "configuration names. They are listed in the scan directory with the "
        "fixture scope and not scanned by default.",
    )
    parser.add_argument(
        "-t",
        "--type",
        action=ListOption,
        nargs="+",
        type=str,
        default=argparse.SUPPRESS,
        dest="project_type",
        help="Override project types if auto-detection is incorrect. Multiple values "
        "supported, and repeating the option adds to them.",
    )
    parser.add_argument(
        "--private-ns",
        default=argparse.SUPPRESS,
        dest="private_ns",
        help="Deprecated: use --internal-package-prefix. Private package namespaces or "
        "name prefixes, comma separated, treated as internal names. They are sent to "
        "public registries only with --probe-public-registries-for-internal.",
    )
    add_internal_package_options(parser)
    parser.add_argument(
        "--probe-public-registries-for-internal",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="probe_public_registries_for_internal",
        help="Ask registry.npmjs.org, pypi.org and crates.io whether they hold the names "
        "given with --private-ns or as internal patterns, and report the ones they do "
        "(dependency confusion). Those names leave your network. Needs the supply-chain "
        "check.",
    )
    parser.add_argument(
        "--fuzzy-search",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="fuzzy_search",
        help="Perform fuzzy search by creating variations of package names. Use this when the input SBOM lacks a PURL.",
    )
    parser.add_argument(
        "--search-order",
        choices=(
            "purl",
            "pcu",
            "cpe",
            "cpu",
            "url",
        ),
        default=argparse.SUPPRESS,
        dest="search_order",
        help="Attributes to use while searching for vulnerabilities. Default: PURL, CPE, URL (pcu).",
    )


def _add_filter_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--severity",
        choices=("low", "medium", "high", "critical"),
        default=argparse.SUPPRESS,
        dest="severity",
        help="Minimum severity threshold to report (low, medium, high, critical). "
        "Only advisories at or above this severity are returned. depscan applies "
        "this floor to the final VDR on any database; on the extended vdb "
        "(VDB_INCLUDE_METADATA) it is additionally pushed down into the search "
        "for speed. Findings with no rated severity are kept.",
    )
    parser.add_argument(
        "--malware-only",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="malware_only",
        help="Report only malware advisories (MAL-*). Works on the default vdb "
        "because is_malware is always populated via the MAL- fallback.",
    )


_SCAN_VDB_DESCRIPTION = (
    "Select which published vdb database the scan downloads. These can also be "
    'persisted in the depscan config file (e.g. vdb_flavor = "app-only"). An '
    "explicit VDB_DATABASE_URL env pin always wins. The `depscan vdb download` "
    "command shares the same options for pre-fetching."
)


def add_vdb_options(
    parser: argparse.ArgumentParser, description: str = _SCAN_VDB_DESCRIPTION
) -> None:
    """Add the database selection options; ``depscan serve`` shares them."""
    vdb_group = parser.add_argument_group("vulnerability database selection", description)
    vdb_group.add_argument(
        "--vdb-flavor",
        choices=(
            "full",
            "full-extended",
            "full-2y",
            "full-2y-extended",
            "full-10y",
            "full-10y-extended",
            "app-only",
            "app-extended",
            "app-2y",
            "app-2y-extended",
            "app-10y",
            "app-10y-extended",
        ),
        default=argparse.SUPPRESS,
        dest="vdb_flavor",
        help="Which published database flavor to use: 'full' (app+OS, NVD "
        "2020+) or 'app-only' (application ecosystems, NVD 2020+), each with "
        "a '-2y' (NVD 2024+, smaller) and '-10y' (NVD 2016+) variant, and "
        "an '-extended' form of all three that adds the metadata tables for "
        "severity, text, alias, reference, symbol and date search "
        "(full-extended, app-extended, full-2y-extended, ...). Default: full.",
    )
    vdb_group.add_argument(
        "--vdb-scope",
        choices=("app", "app+os"),
        default=argparse.SUPPRESS,
        dest="vdb_scope",
        help="Deprecated alias for --vdb-flavor: 'app' maps to app-only and "
        "'app+os' to full, or to their 2y, 10y or -extended flavor with the "
        "other deprecated options. Default: app+os.",
    )
    vdb_group.add_argument(
        "--vdb-time",
        choices=("2y", "default", "10y"),
        default=argparse.SUPPRESS,
        dest="vdb_time",
        help="Deprecated alias for --vdb-flavor: '2y' selects the two-year "
        "and '10y' the 10-year flavor of the chosen scope. Default: default.",
    )
    vdb_group.add_argument(
        "--vdb-extended",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="vdb_extended",
        help="Deprecated alias selecting the -extended (metadata) flavor of "
        "the chosen scope and window, needed for severity, text, alias, reference, "
        "symbol, and date search. Auto-selected when --severity is set.",
    )
    vdb_group.add_argument(
        "--vdb-compression",
        choices=("xz", "zst"),
        default=argparse.SUPPRESS,
        dest="vdb_compression",
        help="Compression format. 'xz' (tar.xz) always works; 'zst' (zstd) is "
        "faster to decompress but needs a zstd decompressor. Default: xz.",
    )
    vdb_group.add_argument(
        "--vdb-distro",
        choices=("alpine", "debian", "redhat", "alma", "rocky", "ubuntu"),
        default=argparse.SUPPRESS,
        dest="vdb_distro",
        help="Rejected: vdb 7 publishes no per-distro complete database. Pass "
        "--vdb-flavor full and scan the distro packages, or fetch type shards "
        "with `depscan vdb download`.",
    )
    vdb_group.add_argument(
        "--vdb-image",
        default=argparse.SUPPRESS,
        dest="vdb_image",
        help="Override the vdb image URL verbatim (bypasses the resolver). "
        "Equivalent to setting VDB_DATABASE_URL.",
    )


def _add_render_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--no-universal",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="non_universal_scan",
        help="Depscan would attempt to perform a single universal scan "
        "instead of individual scans per language type.",
    )
    parser.add_argument(
        "--no-vuln-table",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="no_vuln_table",
        help="Do not print the table with the full list of vulnerabilities. "
        "This can help reduce console output.",
    )
    parser.add_argument(
        "--export-evidence-jsonl",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="export_evidence_jsonl",
        help="Also write the evidence records as evidence.jsonl, the export "
        "format, beside the SQLite store the scan reads and writes.",
    )
    parser.add_argument(
        "--explanation-mode",
        choices=(
            "Endpoints",
            "EndpointsAndReachables",
            "NonReachables",
            "LLMPrompts",
        ),
        default=argparse.SUPPRESS,
        dest="explanation_mode",
        help="Style of explanation needed. Defaults to Endpoints and Reachables.",
    )
    parser.add_argument(
        "--annotate",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="annotate",
        help="Include the generated text VDR report as an annotation. Defaults to true when explain is enabled; false otherwise.",
    )


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "scan",
        help="Scan a project, BOM, purl or container image for vulnerabilities.",
    )
    add_scan_options(parser)


# --- the internal namespace ------------------------------------------------------


def internal_argv(args: argparse.Namespace) -> list:
    """The argv the internal parser gets: ``--config`` when given.

    Without it the internal parser falls back to its own default config path
    (``DEPSCAN_CONFIG`` or ``$PWD/.config/depscan.toml``), exactly as a v6
    scan did.
    """
    config = getattr(args, "config", None)
    return ["--config", config] if config else []


def apply_scan_options(args: argparse.Namespace, internal) -> set:
    """Apply the options this invocation passed onto the internal namespace.

    The internal namespace carries the environment-backed defaults and the
    TOML file's values, and the explicitly passed options win over both.
    Returns the internal dests the command line set. ``config show`` performs
    the same step to name "command line" as a value's source.
    """
    applied = set()
    for dest, value in vars(args).items():
        if dest in _NOT_INTERNAL_DESTS:
            continue
        internal_dest = _SCAN_TO_INTERNAL_DESTS.get(dest, dest)
        if hasattr(internal, internal_dest):
            setattr(internal, internal_dest, value)
            applied.add(internal_dest)
    return applied


def offline_requested(args: argparse.Namespace, internal=None) -> bool:
    """Whether this invocation asked for the offline guarantee.

    True for ``--offline``, for the ``offline`` key in ``depscan.toml``
    (which lands on the internal namespace with the other config values),
    and for the ``offline`` profile, which carries the same options.
    """
    if getattr(args, "offline", False):
        return True
    if getattr(args, "profile", None) == "offline":
        return True
    if internal is not None and getattr(internal, "offline", False):
        return True
    return False


def apply_offline_options(
    args: argparse.Namespace, internal, sources: dict, resolution=None
) -> None:
    """Apply the offline profile's options on top of the chosen profile.

    ``--offline`` holds the offline profile's guarantees whatever
    ``--profile`` says, so its options land after the profile's own and
    before the explicitly passed ones, which :func:`offline_conflicts`
    then checks. A supply-chain check the user asked for keeps its audit:
    cdx-audit runs with its own ``--offline`` option and makes no request,
    and the stage records what that audit could not assess.
    """
    keep_audit = resolution is not None and "supply-chain" in resolution.checks
    for dest, value in checks_table.PROFILES["offline"].options:
        if dest == "risk_audit" and keep_audit:
            continue
        setattr(internal, dest, value)
        sources[dest] = "checks"
    internal.offline = True
    sources["offline"] = "checks"


#: The option values that reach the network whatever ``--offline`` says:
#: ``(dest, test, what the option is, why it needs the network)``.
_OFFLINE_CONFLICTS = (
    (
        "cdxgen_server",
        bool,
        "--cdxgen-server",
        "it sends the project to a cdxgen server",
    ),
    (
        "bom_engine",
        lambda value: value == "CdxgenServerGenerator",
        "--bom-engine CdxgenServerGenerator",
        "it sends the project to a cdxgen server",
    ),
    (
        "bom_engine",
        lambda value: value == "CdxgenImageBasedGenerator",
        "--bom-engine CdxgenImageBasedGenerator",
        "it runs cdxgen from a container image, which the container engine "
        "pulls when it is not present",
    ),
    (
        "probe_public_registries_for_internal",
        bool,
        "--probe-public-registries-for-internal",
        "it asks public registries about the listed names",
    ),
    (
        "install_deps",
        bool,
        "--install-deps",
        "the installs download the project's packages from their registries",
    ),
)


def offline_conflicts(internal) -> List[str]:
    """Why the options on ``internal`` break the offline guarantee.

    One message per option value that would reach the network, whether it
    came from the command line, ``depscan.toml`` or the environment. Empty
    when nothing conflicts.
    """
    messages = []
    for dest, test, what, why in _OFFLINE_CONFLICTS:
        if test(getattr(internal, dest, None)):
            messages.append(
                f"--offline cannot be combined with {what}: {why}. Drop one of the two."
            )
    return messages


def scan_namespace(args: argparse.Namespace, *, resolution=None) -> argparse.Namespace:
    """Build the internal namespace for the scan these arguments describe.

    The internal parser supplies the environment-backed defaults and the TOML
    file's values, the resolved checks and profile settings land on their
    internal dests, the explicitly passed options are applied on top of them
    (they win over every profile and check setting), and the ``--exclude-type``
    values are parsed onto the internal ``exclude_types`` list. Nothing
    downstream reads the v7 names.
    """
    if resolution is None:
        resolution = checks_table.resolve(args)
    internal, _sources = resolved_namespace(args, resolution)
    if "license" in resolution.checks and not offline_requested(args, internal):
        # The license analysis turns on through this environment variable,
        # exactly as v6's ``-t license`` set it in finalize_setup. Appending
        # the pseudo type alone reaches only source scans: a BOM, BOM
        # directory or purl scan never reads the project types, and the
        # licenses stage consults this variable directly. Offline mode
        # leaves it unset: cdxgen's license fetch reads remote registries
        # (the FETCH_LICENSE env var, cdxgen lib/core/env.js), and the
        # licenses stage records the check as not assessed instead.
        os.environ["FETCH_LICENSE"] = "true"
    return internal


def resolved_namespace(args: argparse.Namespace, resolution, conflicts: Optional[list] = None):
    """The internal namespace and the dests the resolution and command line set.

    Returns ``(internal, sources)`` where ``sources`` maps each dest the
    checks, the profile or the command line set to ``"checks"`` or
    ``"command line"``. ``config show`` reports these sources; the scan verb
    uses only the namespace. Nothing here touches the environment.

    ``conflicts``, when given, receives the :func:`offline_conflicts`
    messages of an offline scan. The values ``depscan.toml`` and the
    environment set are checked before the offline options replace them,
    and the command line's after, so a conflict from any of them is named.
    """
    internal = build_parser().parse_args(internal_argv(args))
    sources = {}
    for dest, value in resolution.options.items():
        setattr(internal, dest, value)
        sources[dest] = "checks"
    offline = offline_requested(args, internal)
    if offline:
        if conflicts is not None:
            conflicts.extend(offline_conflicts(internal))
        apply_offline_options(args, internal, sources, resolution)
    for dest in apply_scan_options(args, internal):
        sources[dest] = "command line"
    if offline and conflicts is not None:
        for message in offline_conflicts(internal):
            if message not in conflicts:
                conflicts.append(message)
    _apply_excluded_types(args, internal)
    if getattr(args, "exclude_types", None) is not None:
        sources["exclude_types"] = "command line"
    for dest in _append_check_lists(internal, resolution):
        sources.setdefault(dest, "checks")
    return internal, sources


def _apply_excluded_types(args: argparse.Namespace, internal) -> None:
    """Parse the repeatable, comma-separated ``--exclude-type`` values."""
    raw = getattr(args, "exclude_types", None)
    if raw is None:
        return
    if isinstance(raw, str):
        raw = [raw]
    parsed = [name.strip() for item in raw for name in str(item).split(",") if name.strip()]
    internal.exclude_types = list(dict.fromkeys(parsed))


def _append_check_lists(internal, resolution) -> set:
    """Append the check-added types and techniques after the explicit options.

    The license check appends the ``license`` pseudo type and the binary check
    the ``binary-analysis`` technique, also to a value the user passed, so an
    explicit ``--type`` never silently drops a requested check. Returns
    the dests it changed.
    """
    changed = set()
    for project_type in resolution.append_project_types:
        if project_type not in internal.project_type:
            internal.project_type = [*internal.project_type, project_type]
            changed.add("project_type")
    techniques = list(internal.techniques or [])
    for technique in resolution.append_techniques:
        if technique not in techniques:
            techniques.append(technique)
            changed.add("techniques")
    internal.techniques = techniques or None
    # Which techniques the checks added, beside whatever the user passed:
    # create_bom keeps them out of the cdxgen invocation on a source scan,
    # because a check's technique (the binary check's binary-analysis)
    # narrows cdxgen's inventory instead of adding an analysis beside it.
    internal.check_appended_techniques = list(resolution.append_techniques) or None
    return changed


# --- the targets -----------------------------------------------------------------


@dataclass(frozen=True)
class _Refusal:
    """A failure that stops the scan verb as a whole, before any scan runs.

    ``message`` is the text that goes on stderr in every format and the
    error document's ``message`` in json format; ``details`` is the error
    document's verb-specific payload.
    """

    exit_code: int
    message: str
    details: Optional[Dict[str, Any]] = None


#: Forced kinds with no inventory path in this version. Naming one through
#: ``--target-kind`` refuses the run whether or not targets were given;
#: detection can additionally find an iOS app on a ``.ipa`` file.
_UNSCANNABLE_FORCED_KINDS = ("ios", "firmware")


def _forced_kind_refusal(kind: str) -> _Refusal:
    """Why a run forced into ``kind`` is refused: the exit 4 refusal."""
    if kind == "firmware":
        message = "Firmware targets have no inventory path in this version."
        return _Refusal(EXIT_REQUIREMENT_NOT_MET, message, {"capability": None, "reason": message})
    mobile = doctor_lib.capability_unavailable_reason("mobile", {}, {})
    message = f"iOS targets need the mobile capability, which cannot scan them: {mobile}"
    return _Refusal(EXIT_REQUIREMENT_NOT_MET, message, {"capability": "mobile", "reason": mobile})


def _resolve_targets(args: argparse.Namespace, offline: Optional[bool] = None):
    """Detect every target's kind; returns ``(entries, refusal)``.

    ``entries`` holds one ``(target, kind, refusal)`` triple per given
    target, in the given order: a refused target (a source target that does
    not exist) carries no kind and its refusal reason, so the json output can
    report it instead of silently dropping it, while a multi-target run still
    scans the remaining targets. ``entries`` is None when the whole run is
    refused, and ``refusal`` is then the :class:`_Refusal` to report (exit 4,
    for a kind this version cannot scan). Each detection is logged with its
    reason; a whole-run refusal is logged by the caller, in the format the
    caller writes.

    ``offline`` says whether the scan runs offline; None reads it from the
    command line alone. An offline scan refuses a git or container target
    that only the network can read; a docker-save archive or an OCI layout
    directory on disk is scanned.
    """
    from depscan.lib.pipeline import _remote_input

    if offline is None:
        offline = offline_requested(args)
    forced = getattr(args, "target_kind", None)
    if forced in _UNSCANNABLE_FORCED_KINDS:
        return None, _forced_kind_refusal(forced)
    # Only the command line's own -t counts as explicit: the value on the
    # parsed args is what the user passed, while the internal namespace also
    # carries config-file, environment and check-added types.
    explicit_types = vars(args).get("project_type")
    entries: List[Tuple[str, Optional[str], Optional[str]]] = []
    for target in getattr(args, "targets", None) or []:
        if forced:
            kind, reason = forced, f"forced with --target-kind {forced}"
        else:
            try:
                kind, reason = detect_kind(target, explicit_types)
            except OSError as exc:
                message = f"The target {target} cannot be read: {exc.strerror or exc}"
                LOG.error(message)
                entries.append((target, None, message))
                continue
        if kind == "ios":
            mobile = doctor_lib.capability_unavailable_reason("mobile", {}, {})
            message = (
                f"The target {target} is an iOS app, which the mobile capability "
                f"cannot scan: {mobile}"
            )
            return None, _Refusal(
                EXIT_REQUIREMENT_NOT_MET, message, {"capability": "mobile", "reason": mobile}
            )
        if offline and kind in ("git", "container") and _remote_input(target):
            message = (
                f"The target {target} cannot be read without network access; "
                "--offline was set. Clone the repository or pull the image first "
                "and pass the local path."
            )
            LOG.error(message)
            entries.append((target, None, message))
            continue
        if kind == "source" and not os.path.exists(target):
            message = _missing_source_message(target)
            LOG.error(message)
            entries.append((target, None, message))
            continue
        LOG.debug("Target %s: kind %s (%s)", target, kind, reason)
        entries.append((target, kind, None))
    return entries, None


def _missing_source_message(target: str) -> str:
    """Why a source target that does not exist cannot be scanned."""
    if target.startswith(("http://", "https://")):
        return (
            f"The target '{target}' is a URL to an archive file, which dep-scan "
            "does not download; download it and pass the file instead."
        )
    return f"The source target '{target}' does not exist."


def _inventory_skip_requirements(kinds: List[str]) -> Tuple[str, ...]:
    """The requirements a run on targets of these kinds cannot fail on.

    A run whose every scannable target is a BOM file or BOM directory
    produces no BOM, so it never calls cdxgen or the language plugins
    (:data:`doctor_lib.BOM_PRODUCER_REQUIREMENTS`): it reads the slices
    already next to the inventory, and where there are none it records
    reachability as not assessed. Every other kind keeps the full
    requirements, since such a scan needs those tools to produce the slices.
    """
    if kinds and all(kind in ("bom", "bom-dir") for kind in kinds):
        return doctor_lib.BOM_PRODUCER_REQUIREMENTS
    return ()


def _capability_gate(args: argparse.Namespace, names, skip_requirements: Tuple[str, ...] = ()):
    """Collect one doctor report when checks or a profile were requested.

    Each explicitly requested check whose doctor capability is
    not-implemented or unavailable stops the verb with exit 4 before any scan
    work. A check named next to ``all`` is explicitly requested and gated the
    same way, while the ``all`` expansion itself never gates: its unavailable
    checks become not-assessed entries instead. Without ``--checks`` and
    without ``--profile`` no report is collected here at all: the scan
    directory's own setup collects the one it records. Returns
    ``(report, refusal)``, ``refusal`` the :class:`_Refusal` to report when
    the gate stopped the verb; the report is the one the scans reuse. The
    refusal is logged by the caller, in the format the caller writes.

    ``skip_requirements`` are the requirements the verb's targets cannot
    fail on (:func:`_inventory_skip_requirements`).
    """
    profile_name = getattr(args, "profile", None)
    named = [name for name in names if name != checks_table.ALL_CHECKS]
    if not names and profile_name is None:
        return None, None
    report = doctor_lib.doctor()
    if named:
        requested = named
    elif profile_name is not None:
        requested = list(checks_table.PROFILES[profile_name].checks)
    else:
        # Only the all expansion was requested.
        return report, None
    tools = report.tools_by_name()
    table = checks_table.check_table()
    for name in requested:
        capability = table[name].capability
        if capability is None:
            continue
        reason = doctor_lib.capability_unavailable_reason(
            capability,
            tools,
            report.data,
            skip_requirements,
        )
        if reason:
            return None, _Refusal(
                EXIT_REQUIREMENT_NOT_MET,
                f"The {name} check cannot run on this machine: {reason}",
                {"capability": capability, "reason": reason},
            )
    return report, None


# --- the scans -------------------------------------------------------------------


def _prepare_decisions(
    args, default_gate: Optional[Tuple[str, ...]] = None
) -> Tuple[Optional[Any], Optional[_Refusal]]:
    """Check the decisions options before any target resolves.

    A --fail-on expression, a VEX document or a named decisions file that
    cannot be used is a usage error whatever else is wrong, the same
    treatment as a broken exploitability rule table. ``default_gate`` is
    the expression list of the scan profile's default gate; a target runs
    it only when the command line named no --fail-on expression and the
    target has no decisions file.
    """
    try:
        return (
            decisions_lib.parse_options(
                verb="scan",
                decisions=getattr(args, "decisions", None),
                fail_on=getattr(args, "fail_on", None) or (),
                vex=getattr(args, "vex", None) or (),
                baseline=getattr(args, "baseline", None),
                config=getattr(args, "config", None),
                default_gate=default_gate or (),
                default_gate_profile=getattr(args, "profile", None),
            ),
            None,
        )
    except decisions_lib.DecisionsUsageError as exc:
        return None, _Refusal(EXIT_USAGE, str(exc))


def _decisions_for_target(
    prepared, target: str, kind: str
) -> Tuple[Optional[Any], Optional[_Refusal]]:
    """The decisions one target's scan applies.

    A named file applies to every target. Otherwise the target resolves its
    own: the environment, the configuration files, and a directory target's
    own .depscan/decisions.toml. A file that cannot be used refuses the
    target, and the run exits 2, because it is a usage error.
    """
    target_dir = target if kind == "source" and os.path.isdir(target) else None
    try:
        return decisions_lib.load_for_target(prepared, target_dir=target_dir), None
    except decisions_lib.DecisionsUsageError as exc:
        return None, _Refusal(EXIT_USAGE, str(exc))


def run(args: argparse.Namespace) -> int:
    """Run the scan verb; the process exit code.

    Usage errors (an unknown check name, a broken decisions file, a
    --fail-on expression or VEX document that does not parse) exit 2, a kind
    this version cannot scan exits 4, and the exit code of the scans
    themselves is: 1 or 2 of any scan win over the gate codes, and otherwise
    the gate's code stands, 4 (a requirement that was not assessed) over 3
    (an expectation with action fail that matched). A run without a
    decisions file, --fail-on or --baseline never gates, so findings keep
    the exit code they always had. A refusal that stops the verb
    as a whole writes the error document on stdout in json format, next to
    the message on stderr; a run whose targets partly fail still writes the
    ``{"scans": [...]}`` object, with each failed target's error inside its
    entry, and exits with the highest code. An error that is not the
    expected one, in json format, never leaves stdout without a document:
    a scan that crashes is its target's failed entry, and anything that
    stops the verb itself writes the error document and exits 1.
    """
    json_output = args.format == "json"
    names = checks_table.parse_checks(getattr(args, "checks", None))
    unknown = checks_table.unknown_checks(names)
    if unknown:
        message = (
            f"depscan scan: unknown check {', '.join(unknown)}; known checks: "
            f"{', '.join(checks_table.check_names())}"
        )
        if json_output:
            print_error_document(EXIT_USAGE, "scan", message, {"unknownChecks": list(unknown)})
        else:
            print(message, file=sys.stderr)
        return EXIT_USAGE
    # The rule table is validated before any target resolves or any tool is
    # probed, so a broken override is a usage error whatever else is wrong.
    try:
        rules_path, rules_error = _exploitability_rules_error(args)
    except Exception as exc:
        return _unexpected_failure(json_output, exc)
    if rules_error is not None:
        if json_output:
            print_error_document(EXIT_USAGE, "scan", rules_error, {"path": json_path(rules_path)})
        else:
            print(rules_error, file=sys.stderr)
        return EXIT_USAGE
    try:
        focus_path, focus_error = _focus_rules_error(args)
    except Exception as exc:
        return _unexpected_failure(json_output, exc)
    if focus_error is not None:
        if json_output:
            details = {"path": json_path(focus_path)} if focus_path else None
            print_error_document(EXIT_USAGE, "scan", focus_error, details)
        else:
            print(focus_error, file=sys.stderr)
        return EXIT_USAGE
    # The [tools] tables of depscan.toml are checked next, so an unknown tool
    # or an argument dep-scan owns stops the run before any tool is probed.
    try:
        tools_error = _tools_error(args)
    except Exception as exc:
        return _unexpected_failure(json_output, exc)
    if tools_error is not None:
        if json_output:
            print_error_document(EXIT_USAGE, "scan", tools_error, None)
        else:
            print(tools_error, file=sys.stderr)
        return EXIT_USAGE
    # The [crypto] table is checked next to [tools], so an unknown key in
    # the project context stops the run before any target resolves.
    try:
        crypto_message = _crypto_error(args)
    except Exception as exc:
        return _unexpected_failure(json_output, exc)
    if crypto_message is not None:
        if json_output:
            print_error_document(EXIT_USAGE, "scan", crypto_message, None)
        else:
            print(crypto_message, file=sys.stderr)
        return EXIT_USAGE
    # The internal package patterns are built here, once for every target,
    # so invalid ones stop the run before any tool is probed.
    try:
        internal_packages, internal_message = _internal_packages(args)
    except Exception as exc:
        return _unexpected_failure(json_output, exc)
    if internal_message is not None:
        if json_output:
            print_error_document(EXIT_USAGE, "scan", internal_message, None)
        else:
            print(internal_message, file=sys.stderr)
        return EXIT_USAGE
    from xbom_lib import tool_settings

    for message in tool_settings.retired_env_messages():
        LOG.warning(message)
    # The decisions options are validated before any target resolves, for
    # the same reason the rule table is; the default file of a directory
    # target loads per target, because each target has its own. A profile
    # that carries a default gate runs it on each target that has no policy
    # of its own: no --fail-on expression on the command line and no
    # decisions file with a gate for the target, whether --decisions, the environment,
    # the configuration or the target's own .depscan/decisions.toml named
    # it. A file with an expect or require entry, or an empty expect list,
    # replaces the profile's default; a file of triage decisions does not.
    default_gate = tuple(checks_table.resolve(args, expand=False).fail_on)
    prepared, refusal = _prepare_decisions(args, default_gate=default_gate)
    if refusal is not None:
        if json_output:
            print_error_document(refusal.exit_code, "scan", refusal.message, refusal.details)
        else:
            LOG.error(refusal.message)
        return refusal.exit_code
    # An offline scan whose options would reach the network is refused
    # before any target resolves or any stage runs, whichever of the
    # command line, depscan.toml or the environment set the option.
    try:
        offline, conflicts = _offline_state(args)
    except Exception as exc:
        return _unexpected_failure(json_output, exc)
    if conflicts:
        message = "depscan scan: " + " ".join(conflicts)
        if json_output:
            print_error_document(EXIT_USAGE, "scan", message, {"offlineConflicts": conflicts})
        else:
            print(message, file=sys.stderr)
        return EXIT_USAGE
    entries, refusal = _resolve_targets(args, offline=offline)
    if entries is None:
        # The pair contract: a None entries always carries its refusal.
        assert refusal is not None
        if json_output:
            print_error_document(refusal.exit_code, "scan", refusal.message, refusal.details)
        else:
            LOG.error(refusal.message)
        return refusal.exit_code
    skip_requirements = _inventory_skip_requirements(
        [kind for _target, kind, _refusal in entries if kind is not None]
    )
    report, gate_refusal = _capability_gate(args, names, skip_requirements)
    if gate_refusal is not None:
        if json_output:
            print_error_document(
                gate_refusal.exit_code, "scan", gate_refusal.message, gate_refusal.details
            )
        else:
            LOG.error(gate_refusal.message)
        return gate_refusal.exit_code
    try:
        resolution = checks_table.resolve(
            args, doctor_report=report, skip_requirements=skip_requirements
        )
        internal = scan_namespace(args, resolution=resolution)
        internal.internal_packages = internal_packages
        if json_output:
            internal.no_banner = True
        with stdout_on_stderr(json_output) as saved_stdout:
            outcomes = _run_all_scans(args, internal, resolution, entries, report, prepared)
        exit_code = decisions_lib.combine_run_exit([code for code, _ in outcomes])
        if json_output:
            _print_json_outcomes(outcomes, saved_stdout)
        return exit_code
    except Exception as exc:
        # api.scan translates a stopped stage into ScanError, so this is an
        # error of the verb itself: the resolution, the namespace, or the
        # printing. The redirect above is already undone by its finally.
        return _unexpected_failure(json_output, exc)


def _exploitability_rules_error(args) -> Tuple[Optional[str], Optional[str]]:
    """The override rule table path and why it cannot be used, if it cannot.

    The path comes from ``--exploitability-rules`` or the ``depscan.toml``
    key, resolved the way the scan resolves it. A named override is validated
    against the published schema, so a broken table is a usage error (exit 2)
    naming the schema's findings, never a scan that grades on a table nobody
    checked. The bundled table needs no check here: its own tests validate it.
    """
    # Only the options matter here, so the all expansion and its tool
    # probes are left to the resolution the scan itself makes.
    internal, _sources = resolved_namespace(args, checks_table.resolve(args, expand=False))
    path = getattr(internal, "exploitability_rules", None)
    if not path:
        return None, None
    from analysis_lib.findings.exploitability import load_rules

    try:
        load_rules(str(path))
    except ValueError as exc:
        return str(path), f"depscan scan: the exploitability rules file is unusable: {exc}"
    return str(path), None


def tools_error(internal, verb: str = "scan") -> Optional[str]:
    """Why the ``[tools]`` configuration of ``internal`` is unusable, or None.

    The message names the table, the key and the tool, and for an unknown
    tool lists the known ones.
    """
    from xbom_lib import tool_settings

    try:
        tool_settings.validate(getattr(internal, "tools", None))
    except tool_settings.ToolSettingsError as exc:
        return f"depscan {verb}: the tools configuration in depscan.toml is unusable: {exc}"
    return None


def _offline_state(args) -> Tuple[bool, List[str]]:
    """Whether the scan runs offline, from any source, and the options
    that conflict with it (see :func:`offline_conflicts`)."""
    conflicts: List[str] = []
    internal, _sources = resolved_namespace(
        args, checks_table.resolve(args, expand=False), conflicts
    )
    return offline_requested(args, internal), conflicts


def _tools_error(args) -> Optional[str]:
    """Validate the ``[tools]`` tables before scanning."""
    internal, _sources = resolved_namespace(args, checks_table.resolve(args, expand=False))
    return tools_error(internal)


def crypto_error(internal, verb: str = "scan") -> Optional[str]:
    """Why the ``[crypto]`` table of ``internal`` is unusable, or None. The
    message names the table and the key, and for an unknown key lists the
    known ones."""
    from depscan.lib import crypto_settings

    try:
        crypto_settings.validate(getattr(internal, "crypto", None))
    except crypto_settings.CryptoSettingsError as exc:
        return f"depscan {verb}: the crypto configuration in depscan.toml is unusable: {exc}"
    return None


def _crypto_error(args) -> Optional[str]:
    """Validate the ``[crypto]`` table before scanning."""
    internal, _sources = resolved_namespace(args, checks_table.resolve(args, expand=False))
    return crypto_error(internal)


def internal_packages_of(internal, verb: str = "scan"):
    """The internal package settings of ``internal`` and why they cannot be
    used: ``(settings, None)`` or ``(None, message)``. The message holds no
    pattern and no file path."""
    try:
        return internal_settings.settings_from_options(internal), None
    except InternalPatternError as exc:
        return None, f"depscan {verb}: {exc}"


def _internal_packages(args):
    """Build the internal package settings before scanning."""
    internal, _sources = resolved_namespace(args, checks_table.resolve(args, expand=False))
    return internal_packages_of(internal)


def _focus_rules_error(args) -> Tuple[Optional[str], Optional[str]]:
    """Validate ``--focus-rules`` and ``--focus-limit`` before scanning."""
    internal, _sources = resolved_namespace(args, checks_table.resolve(args, expand=False))
    from analysis_lib.findings.focus_rules import load_focus_rules, validate_focus_limit

    limit = getattr(internal, "focus_limit", None)
    if limit is not None:
        try:
            validate_focus_limit(limit)
        except ValueError as exc:
            return None, f"depscan scan: {exc}"
    path = getattr(internal, "focus_rules", None)
    if not path:
        return None, None
    try:
        load_focus_rules(str(path))
    except ValueError as exc:
        return str(path), f"depscan scan: the focus rules file is unusable: {exc}"
    return str(path), None


def _unexpected_failure(json_output: bool, exc: Exception) -> int:
    """Report a scan verb that stopped with an unexpected error.

    The message goes on stderr as text with its traceback; in json format
    the error document follows on stdout, so the stream never carries
    nothing. The exit code is 1, the "could not run" code of the table.
    """
    message = _unexpected_error_message(exc)
    LOG.exception("The scan stopped with an unexpected error: %s", message)
    if json_output:
        print_error_document(EXIT_FAILURE, "scan", message)
    return EXIT_FAILURE


def _unexpected_error_message(exc: Exception) -> str:
    """One-line description of an unexpected error, never empty."""
    return f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__


def _run_all_scans(args, internal, resolution, entries, doctor_report, prepared):
    """One scan per given target; a single scan for zero or one target.

    Returns one ``(exit_code, entry)`` per given target, in the given order:
    a scanned entry is ``{"target", "kind", "scanDir", "manifest",
    "findings", "expectations"}``, and a refused entry is ``{"target",
    "kind": None, "error": <refusal reason>}`` for a target the detection
    refused, whose scan crashed with an unexpected error, or whose
    decisions file cannot be used, so the json output never silently
    drops a target and the remaining targets still run. More than one target
    writes each scan into ``<reports-dir>/<n>-<name>/``, with ``n`` the
    target's 1-based index in the given list; zero or one target uses
    ``--reports-dir`` as given. Zero targets scans the source the internal
    options name, as the one entry's ``target``: the normalised absolute
    path it names when it names a path, and the value verbatim otherwise,
    as an image reference from the environment is.
    """
    base_reports_dir = internal.reports_dir
    given = list(getattr(args, "targets", None) or [])
    if not given:
        # Zero targets means the current directory, with the internal
        # default and no per-target override.
        target = _zero_target_target(internal)
        decisions, refusal = _decisions_for_target(prepared, str(internal.src_dir_image), "source")
        if refusal is not None:
            return [
                (refusal.exit_code, {"target": target, "kind": None, "error": refusal.message})
            ]
        options = argparse.Namespace(**vars(internal))
        try:
            code, document = _scan_one(options, resolution, doctor_report, decisions=decisions)
        except Exception as exc:
            return [(1, _crash_entry(target, exc))]
        return [(code, {"target": target, "kind": "source", **document})]
    multiple = len(given) > 1
    outcomes = []
    for index, (target, kind, refusal) in enumerate(entries, start=1):
        if kind is None:
            # A target the detection refused; it was already logged.
            outcomes.append((1, {"target": _json_target(target), "kind": None, "error": refusal}))
            continue
        options = argparse.Namespace(**vars(internal))
        try:
            _apply_target_options(options, target, kind, args, resolution)
            if multiple:
                options.reports_dir = os.path.join(
                    base_reports_dir, f"{index}-{_target_directory_name(target)}"
                )
            elif kind == "bom-dir" and _no_reports_dir_requested(args, internal):
                # v6's reuse rule: a lone BOM directory target with no reports
                # directory requested writes its reports into the BOM directory,
                # so the scan directory, the VDR and the findings land together
                # and the directory loads back. The internal reports directory
                # is never empty (the env variable or <cwd>/reports), so the
                # pipeline's own rule cannot fire from this verb.
                options.reports_dir = os.path.realpath(target)
            decisions, decisions_refusal = _decisions_for_target(prepared, target, kind)
            if decisions_refusal is not None:
                LOG.error(decisions_refusal.message)
                outcomes.append(
                    (
                        decisions_refusal.exit_code,
                        {
                            "target": _json_target(target),
                            "kind": None,
                            "error": decisions_refusal.message,
                        },
                    )
                )
                continue
            code, document = _scan_one(options, resolution, doctor_report, decisions=decisions)
        except Exception as exc:
            outcomes.append((1, _crash_entry(target, exc)))
            continue
        outcomes.append((code, {"target": _json_target(target), "kind": kind, **document}))
    return outcomes


def _json_target(target: str) -> str:
    """The ``target`` field of a scan entry.

    A target that names a local path, existing or not, takes the absolute
    form every path in a json document has; a package URL, a URL and an
    image reference that is not a local path are kept as given.
    """
    if target.startswith(("pkg:", "git@")) or "://" in target:
        return target
    if os.path.exists(target) or detect_kind(target)[0] != "container":
        return json_path(target) or target
    return target


def _zero_target_target(internal) -> str:
    """The target string the zero-target entry reports.

    The internal source is the current directory or whatever
    ``DEPSCAN_SOURCE_DIR_IMAGE`` names. A path keeps the absolute,
    slash-separated form; a value that names no path, as an image reference
    does, is reported verbatim instead of becoming a path that was never
    scanned.
    """
    source = internal.src_dir_image
    if os.path.isabs(source) or os.path.exists(source):
        normalised = json_path(source)
        if normalised is not None:
            return normalised
    return source


def _crash_entry(target: str, exc: Exception) -> dict:
    """The failed entry of a scan that crashed with an unexpected error.

    The entry keeps the refused shape, ``kind`` null, so an entry without a
    scan document is always an ``error`` entry with no kind. The message and
    its traceback are logged on stderr.
    """
    message = _unexpected_error_message(exc)
    LOG.exception(
        "The scan of the target %s stopped with an unexpected error: %s", target, message
    )
    return {"target": _json_target(target), "kind": None, "error": message}


def _no_reports_dir_requested(args: argparse.Namespace, internal) -> bool:
    """Whether nothing named a reports directory for this invocation.

    The command line (``--reports-dir`` passed), the ``DEPSCAN_REPORTS_DIR``
    environment variable and a config file each count as naming one; the
    config file shows through as an internal value away from the built-in
    default of ``<cwd>/reports``.
    """
    if "reports_dir" in vars(args):
        return False
    if os.getenv("DEPSCAN_REPORTS_DIR"):
        return False
    return internal.reports_dir == os.path.join(os.getcwd(), "reports")


def _apply_target_options(options, target: str, kind: str, args, resolution) -> None:
    """Land one target on the internal namespace's inventory paths."""
    if kind == "purl":
        options.search_purl = target
    elif kind == "bom":
        options.bom = target
    elif kind == "bom-dir":
        options.bom_dir = target
    else:
        # git, container, binary, android and source all scan through the
        # source directory or image argument.
        options.src_dir_image = target
    forced_type = _TARGET_PROJECT_TYPES.get(kind)
    if forced_type and not hasattr(args, "project_type"):
        # The kind names the inventory path, so it names the type too; the
        # check-added types (license) survive the replacement.
        appended = [ptype for ptype in resolution.append_project_types if ptype != forced_type]
        options.project_type = [forced_type, *appended]


def _scan_one(options, resolution, doctor_report, *, decisions=None):
    """Run one scan, reusing the gate's doctor report and recording the
    not-assessed checks; returns the exit code and the json document.

    The exit code is the scan's own, 1 when it stopped early, with the
    gate's code standing when the scan finished: 4 when a decision
    requirement found the capability it names was not assessed, 3 when a
    fail-action expectation matched, and 0 otherwise. A scan without
    decisions work keeps the exit code it always had. A scan that stopped
    early reports the manifest the pipeline still wrote on the way out and
    no findings, and its code wins over the gate's; one that stopped before it
    wrote a manifest is a refused entry. ``scanDir`` carries the
    absolute, slash-separated form; the manifest and the findings keep the
    scan-directory-relative paths their schemas define, with ``scanDir`` as
    their root.
    """
    earlier = manifest_stamp(options.reports_dir)
    try:
        result = api.scan(
            options,
            doctor_report=doctor_report,
            checks_not_assessed=resolution.not_assessed or None,
            decisions=decisions,
        )
    except api.ScanError as exc:
        # The stage already logged why the scan stopped.
        if manifest_stamp(options.reports_dir) in (None, earlier):
            return 1, {"kind": None, "error": str(exc)}
        return (
            1,
            {
                "scanDir": json_path(options.reports_dir),
                "manifest": _read_manifest(options.reports_dir),
                "findings": [],
                "expectations": None,
            },
        )
    document = {
        "scanDir": json_path(result.reports_dir),
        "manifest": result.manifest,
        "findings": result.findings,
        "expectations": result.expectations,
    }
    return decisions_lib.gate_exit(result.expectations), document


def _target_directory_name(target: str) -> str:
    """The directory name a multi-target scan writes this target into.

    The basename for an existing path, otherwise the sanitized reference with
    ``/``, ``\\``, ``:`` and ``@`` replaced, truncated to 60 characters.
    """
    if os.path.exists(target):
        # The absolute path, so "." and a trailing separator still name the
        # directory itself.
        name = os.path.basename(os.path.abspath(target))
    else:
        name = _DIRECTORY_NAME_SEPARATORS.sub("-", target)
    return name[:60] or "target"


# --- the json output -------------------------------------------------------------


def _print_json_outcomes(outcomes, stream) -> None:
    """Print the outcomes as the one ``{"scans": [...]}`` document on the
    saved stdout: one entry per given target, whatever happened to it."""
    print(
        json.dumps({"scans": [entry for _, entry in outcomes]}, indent=2),
        file=stream,
    )


def manifest_stamp(reports_dir: str):
    """What tells one written manifest in ``reports_dir`` from the next, or
    None without one. A scan refused before it wrote anything leaves the
    manifest of an earlier scan, which must not be reported as its own."""
    try:
        found = os.stat(os.path.join(str(reports_dir), "depscan.manifest.json"))
    except (OSError, ValueError):
        return None
    return found.st_mtime_ns, found.st_ino, found.st_size


def _read_manifest(reports_dir: str):
    """The manifest a stopped scan wrote, or None when it wrote none."""
    path = os.path.join(reports_dir, "depscan.manifest.json")
    try:
        with open(path, encoding="utf-8") as fp:
            return json.load(fp)
    except (OSError, ValueError):
        return None
