import argparse
import os

from analysis_lib.config import SUPPORTED_BOM_PROFILES

from depscan import get_version
from depscan.lib import tomlparse

# CycloneDX spec versions depscan can request from cdxgen. Mirrors cdxgen's
# --spec-version choices. Defaults to 1.6 because Dependency-Track and several
# other consumers do not yet support 1.7.
SUPPORTED_SPEC_VERSIONS = ("1.4", "1.5", "1.6", "1.7", "2.0")
DEFAULT_SPEC_VERSION = "1.6"


def validate_spec_version(value):
    """Validate/normalize a CycloneDX spec version like cdxgen does.

    Accepts numeric or string forms (e.g. ``1.6``, ``"1.6"``, ``2``) and
    returns the canonical ``major.minor`` string. Raises
    ``argparse.ArgumentTypeError`` for anything outside the supported set.
    """
    try:
        canonical = f"{float(str(value).strip()):.1f}"
    except (TypeError, ValueError):
        canonical = None
    if canonical not in SUPPORTED_SPEC_VERSIONS:
        raise argparse.ArgumentTypeError(
            f"Invalid CycloneDX spec version '{value}'. "
            f"Supported versions: {', '.join(SUPPORTED_SPEC_VERSIONS)}."
        )
    return canonical


def build_parser():
    parser = tomlparse.ArgumentParser(
        description="Fully open-source security and license audit for "
        "application dependencies and container images based on "
        "known vulnerabilities and advisories.",
        epilog="Visit https://github.com/owasp-dep-scan/dep-scan to learn more",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        default=False,
        dest="no_banner",
        help="Do not display the logo and donation banner. Please make a donation to OWASP before using this argument.",
    )
    parser.add_argument(
        "-i",
        "--src",
        default=os.getenv("DEPSCAN_SOURCE_DIR_IMAGE", os.getcwd()),
        dest="src_dir_image",
        help="Source directory or container image or binary file",
    )
    parser.add_argument(
        "-o",
        "--reports-dir",
        default=os.getenv("DEPSCAN_REPORTS_DIR", os.path.join(os.getcwd(), "reports")),
        dest="reports_dir",
        help="Reports directory",
    )
    parser.add_argument(
        "--csaf",
        action="store_true",
        default=False,
        dest="csaf",
        help="Generate a OASIS CSAF VEX document",
    )
    parser.add_argument(
        "--csaf-version",
        default="2.1",
        choices=("2.0", "2.1"),
        dest="csaf_version",
        help="CSAF schema version to target (default: 2.1). CSAF 2.1 retains "
        "CVSS v4 scores; 2.0 drops them because the schema has no cvss_v4 slot.",
    )
    parser.add_argument(
        "--profile",
        default="generic",
        choices=SUPPORTED_BOM_PROFILES,
        dest="profile",
        help="Profile to use while generating the BOM. For granular control, use the arguments --bom-engine, --vulnerability-analyzer, or --reachability-analyzer.",
    )
    parser.add_argument(
        "--lifecycle",
        choices=("pre-build", "build", "post-build"),
        nargs="+",
        type=str,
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
        nargs="+",
        type=str,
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
        default="auto",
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
        default="auto",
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
        default="FrameworkReachability",
        dest="reachability_analyzer",
        help="Reachability analyzer to use. Default FrameworkReachability.",
    )
    parser.add_argument(
        "--export-evidence-jsonl",
        action="store_true",
        default=False,
        dest="export_evidence_jsonl",
        help="Also write the evidence records as evidence.jsonl (an export "
        "format; the scan reads and writes the SQLite store evidence.db). "
        "The same export is available after the scan with "
        "`depscan store export`.",
    )
    parser.add_argument(
        "--exploitability-rules",
        default=None,
        dest="exploitability_rules",
        help="Path to a replacement exploitability rule table (YAML), validated "
        "against the depscan-exploitability-rules schema before the scan "
        "starts; an invalid file is a usage error. Default: the bundled "
        "table, analysis_lib/data/exploitability_rules.yaml.",
    )
    parser.add_argument(
        "--focus-rules",
        default=None,
        dest="focus_rules",
        help="Path to a replacement focus rule table (YAML), validated "
        "against the depscan-focus-rules schema before the scan starts; "
        "an invalid file is a usage error. Default: the bundled table, "
        "analysis_lib/data/focus_rules.yaml.",
    )
    parser.add_argument(
        "--focus-limit",
        type=int,
        default=None,
        dest="focus_limit",
        help="Maximum number of findings in the focus set (5 to 12; default "
        "10 or the limit set by the focus rule table).",
    )
    parser.add_argument(
        "--level",
        type=int,
        choices=(0, 1, 2, 3),
        default=1,
        dest="report_level",
        help="Console report detail level: 0 verdict only, 1 adds the focus set, "
        "remedy clusters and coverage panel (default), 2 restores the full "
        "per-category tables, 3 adds evidence ids and focus rule rows.",
    )
    parser.add_argument(
        "--rust-analyzer-backend",
        choices=("stable", "compiler"),
        default=os.getenv("DEPSCAN_RUSI_BACKEND", "stable"),
        dest="rust_analyzer_backend",
        help="rusi (Rust Source Inspector) backend for Rust reachability. "
        "``stable`` (default) is syn-based parsing with no cargo/rustc build "
        "and is safe on untrusted repos. ``compiler`` embeds nightly rustc "
        "and builds the target for higher fidelity -- only use on trusted "
        "input (see rusi THREAT_MODEL). Implied by --deep for Rust projects. "
        "Set DEPSCAN_RUSI_BINARY to point at a non-PATH rusi binary.",
    )
    parser.add_argument(
        "--go-analyzer-network",
        choices=("auto", "offline"),
        default=os.getenv("DEPSCAN_GO_ANALYZER_NETWORK", "auto"),
        dest="go_analyzer_network",
        help="Network mode for golem (Go Source Inspector) reachability. "
        "golem runs with cgo off, so packages that need cgo are not loaded "
        "and their reachability is missing; pass --go-analyzer-cgo to enable "
        "cgo for trusted input. ``auto`` (default) allows golem's package "
        "loader to download missing modules per the user's Go env "
        "(GOFLAGS=-mod=readonly is still set to prevent go.mod rewrites). "
        "``offline`` sets GOPROXY=off to forbid all downloads -- requires a "
        "warm module cache (GOMODCACHE). "
        "Set DEPSCAN_GOLEM_BINARY to point at a non-PATH golem binary.",
    )
    parser.add_argument(
        "--go-analyzer-cgo",
        action="store_true",
        default=os.getenv("DEPSCAN_GO_ANALYZER_CGO", "") in ("true", "1"),
        dest="go_analyzer_cgo",
        help="Allow cgo while golem loads Go packages. Default is cgo off: "
        "packages that need cgo are not loaded and their reachability is "
        "missing. With this flag the C compiler runs with flags taken from "
        "the scanned code and its dependencies, so use it only for input you "
        "trust. Can also be enabled with DEPSCAN_GO_ANALYZER_CGO.",
    )
    parser.add_argument(
        "--no-suggest",
        action="store_false",
        default=True,
        dest="suggest",
        help="Disable suggest mode",
    )
    parser.add_argument(
        "--risk-audit",
        action="store_true",
        default=os.getenv("ENABLE_OSS_RISK", "") in ("true", "1"),
        dest="risk_audit",
        help="Run the supply-chain audit through cdx-audit (the supply-chain check sets this).",
    )
    parser.add_argument(
        "--fail-on-error",
        action="store_true",
        default=os.getenv("DEPSCAN_FAIL_ON_ERROR", "") in ("true", "1"),
        dest="fail_on_error",
        help="Abort the scan with a non-zero exit code instead of silently degrading. "
        "Passed through to cdxgen so extractor failures fail BOM generation, and "
        "applied to blint, rusi, golem, and dosai failures, unreadable reachability "
        "reports, empty slices, and empty package lists.",
    )
    parser.add_argument(
        "--install-deps",
        action="store_true",
        default=False,
        dest="install_deps",
        help="Let cdxgen run the package managers and build tools that install "
        "dependencies. Off by default, so a scan leaves the tree it reads unchanged.",
    )
    parser.add_argument(
        "--include-fixtures",
        action="store_true",
        default=False,
        dest="include_fixtures",
        help="Scan the fixture projects (test, tests, __tests__, fixtures, testdata, "
        "*-repotest and pytest test paths) instead of only listing them.",
    )
    parser.add_argument(
        "--cdxgen-args",
        default=os.getenv("CDXGEN_ARGS"),
        dest="cdxgen_args",
        help="Additional arguments to pass to cdxgen",
    )
    parser.add_argument(
        "--spec-version",
        type=validate_spec_version,
        default=validate_spec_version(os.getenv("CDX_SPEC_VERSION", DEFAULT_SPEC_VERSION)),
        dest="spec_version",
        help="CycloneDX specification version to request from cdxgen. "
        f"Choices: {', '.join(SUPPORTED_SPEC_VERSIONS)}. Defaults to "
        f"{DEFAULT_SPEC_VERSION} (1.7 is not yet supported by Dependency-Track "
        "and some other consumers).",
    )
    parser.add_argument(
        "--private-ns",
        dest="private_ns",
        default=os.getenv("PKG_PRIVATE_NAMESPACE"),
        help="Private package namespaces or name prefixes, comma separated. The "
        "supply-chain audit reports a package whose name starts with one of them "
        "and that a public registry holds (dependency confusion).",
    )
    parser.add_argument(
        "-t",
        "--type",
        nargs="+",
        type=str,
        dest="project_type",
        default=os.getenv("DEPSCAN_PROJECT_TYPE", "universal").split(","),
        help="Override project types if auto-detection is incorrect. Multiple values supported.",
    )
    parser.add_argument(
        "--exclude-types",
        nargs="+",
        type=str,
        dest="exclude_types",
        default=[],
        help="Project types dropped from the detected list before any stage "
        "runs, so no inventory or scan runs for them (an excluded os or "
        "docker type stops the OS and container scans), and passed to cdxgen "
        "as repeated --exclude-type arguments so the BOM contents are "
        "filtered the same way.",
    )
    bom_group = parser.add_mutually_exclusive_group(required=False)
    bom_group.add_argument(
        "--bom",
        dest="bom",
        help="Examine using the given Software Bill-of-Materials (SBOM) file "
        "in CycloneDX format. Use cdxgen command to produce one.",
    )
    bom_group.add_argument(
        "--bom-dir",
        dest="bom_dir",
        help="Examine all the Bill-of-Materials (BOM) files in the given directory.",
    )
    bom_group.add_argument(
        "--purl",
        dest="search_purl",
        help="Scan a single package url.",
    )
    parser.add_argument(
        "--custom-data",
        dest="custom_data",
        help="Path to directory containing custom vulnerability data (JSON/YAML/TOML) to override/augment results.",
    )
    parser.add_argument(
        "--report-template",
        dest="report_template",
        help="Jinja template file used for rendering a custom report",
    )
    parser.add_argument(
        "--report-name",
        default="rendered.report",
        dest="report_name",
        help="Filename of the custom report written to the --reports-dir",
    )
    parser.add_argument(
        "--deep",
        action="store_true",
        default=False,
        dest="deep_scan",
        help="Perform deep scan by passing this --deep argument to cdxgen. "
        "Useful while scanning docker images and OS packages.",
    )
    parser.add_argument(
        "--fuzzy-search",
        action="store_true",
        default=False,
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
        default="pcu",
        dest="search_order",
        help="Attributes to use while searching for vulnerabilities. Default: PURL, CPE, URL (pcu).",
    )
    parser.add_argument(
        "--severity",
        choices=("low", "medium", "high", "critical"),
        default=os.getenv("DEPSCAN_SEVERITY"),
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
        default=False,
        dest="malware_only",
        help="Report only malware advisories (MAL-*). Works on the default vdb "
        "because is_malware is always populated via the MAL- fallback.",
    )
    vdb_group = parser.add_argument_group(
        "vulnerability database selection",
        "Select which published vdb database the scan downloads. These can also be "
        'persisted in the depscan config file (e.g. vdb_flavor = "app-only"). An '
        "explicit VDB_DATABASE_URL env pin always wins. The dedicated "
        "`depscan vdb download` command shares the same options for pre-fetching.",
    )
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
        default=None,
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
        default=None,
        dest="vdb_scope",
        help="Deprecated alias for --vdb-flavor: 'app' maps to app-only and "
        "'app+os' to full, or to their 2y, 10y or -extended flavor with the "
        "other deprecated options. Default: app+os.",
    )
    vdb_group.add_argument(
        "--vdb-time",
        choices=("2y", "default", "10y"),
        default=None,
        dest="vdb_time",
        help="Deprecated alias for --vdb-flavor: '2y' selects the two-year "
        "and '10y' the 10-year flavor of the chosen scope. Default: default.",
    )
    vdb_group.add_argument(
        "--vdb-extended",
        action="store_true",
        default=None,
        dest="vdb_extended",
        help="Deprecated alias selecting the -extended (metadata) flavor of "
        "the chosen scope and window, needed for severity, text, alias, reference, "
        "symbol, and date search. Auto-selected when --severity is set.",
    )
    vdb_group.add_argument(
        "--vdb-compression",
        choices=("xz", "zst"),
        default=None,
        dest="vdb_compression",
        help="Compression format. 'xz' (tar.xz) always works; 'zst' (zstd) is "
        "faster to decompress but needs a zstd decompressor. Default: xz.",
    )
    vdb_group.add_argument(
        "--vdb-distro",
        choices=("alpine", "debian", "redhat", "alma", "rocky", "ubuntu"),
        default=None,
        dest="vdb_distro",
        help="Rejected: vdb 7 publishes no per-distro complete database. Pass "
        "--vdb-flavor full and scan the distro packages, or fetch type shards "
        "with `depscan vdb download`.",
    )
    vdb_group.add_argument(
        "--vdb-image",
        default=None,
        dest="vdb_image",
        help="Override the vdb image URL verbatim (bypasses the resolver). "
        "Equivalent to setting VDB_DATABASE_URL.",
    )
    vdb_group.add_argument(
        "--vdb-offline",
        action="store_true",
        default=False,
        dest="vdb_offline",
        help="Use the local vulnerability database as it is: the freshness "
        "check, the download and the image marker are all skipped, and shard "
        "mode (VDB_USE_SHARDS) is ignored so the local complete database is "
        "read as it is. A missing or empty database still stops the scan with "
        "an error instead of answering with zero findings.",
    )
    parser.add_argument(
        "--no-universal",
        action="store_true",
        default=False,
        dest="non_universal_scan",
        help="Depscan would attempt to perform a single universal scan "
        "instead of individual scans per language type.",
    )
    parser.add_argument(
        "--no-vuln-table",
        action="store_true",
        default=False,
        dest="no_vuln_table",
        help="Do not print the table with the full list of vulnerabilities. "
        "This can help reduce console output.",
    )
    parser.add_argument(
        "--server",
        action="store_true",
        default=False,
        dest="server_mode",
        help="Run depscan as a server",
    )
    parser.add_argument(
        "--server-host",
        default=os.getenv("DEPSCAN_HOST", "127.0.0.1"),
        dest="server_host",
        help="depscan server host",
    )
    parser.add_argument(
        "--server-port",
        default=os.getenv("DEPSCAN_PORT", "7070"),
        dest="server_port",
        help="depscan server port",
    )
    parser.add_argument(
        "--server-allowed-hosts",
        nargs="*",
        help="List of allowed hostnames or IPs that can access the server (e.g., 'localhost 192.168.1.10'). If unspecified, no host allowlist is enforced.",
        default=None,
    )

    parser.add_argument(
        "--server-allowed-paths",
        nargs="*",
        help="List of allowed filesystem paths that can be scanned by the server. Restricts `path` parameter in /scan requests.",
        default=None,
    )
    parser.add_argument(
        "--cdxgen-server",
        default=os.getenv("CDXGEN_SERVER_URL"),
        dest="cdxgen_server",
        help="cdxgen server url. Eg: http://cdxgen:9090",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        default=False,
        dest="enable_debug",
        help="Run depscan in debug mode.",
    )
    output_group = parser.add_mutually_exclusive_group(required=False)
    output_group.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=False,
        dest="quiet",
        help="Makes depscan quiet.",
    )
    output_group.add_argument(
        "--explain",
        action="store_true",
        default=False,
        dest="explain",
        help="Makes depscan to explain the various analysis. Useful for creating detailed reports.",
    )
    parser.add_argument(
        "--explanation-mode",
        choices=(
            "Endpoints",
            "EndpointsAndReachables",
            "NonReachables",
            "LLMPrompts",
        ),
        default="EndpointsAndReachables",
        dest="explanation_mode",
        help="Style of explanation needed. Defaults to Endpoints and Reachables.",
    )
    parser.add_argument(
        "--annotate",
        action="store_true",
        default=False,
        dest="annotate",
        help="Include the generated text VDR report as an annotation. Defaults to true when explain is enabled; false otherwise.",
    )
    parser.add_argument(
        "-v",
        "--version",
        help="Display the version",
        action="version",
        version="%(prog)s " + get_version(),
    )
    return parser
