import inspect

import pytest
import vdb.lib.db as vdb_db
import vdb.lib.search as vsearch

from analysis_lib import search
from analysis_lib.matchbasis import via_of


def test_get_pkg_vendor_name():
    vendor, name = search.get_pkg_vendor_name({"vendor": "angular", "name": "cdk"})
    assert vendor == "angular"
    assert name == "cdk"

    vendor, name = search.get_pkg_vendor_name(
        {"vendor": "", "purl": "pkg:npm/parse5@5.1.0", "name": "parse5"}
    )
    assert vendor == "npm"
    assert name == "parse5"


def test_get_pkgs_by_scope():
    scoped_pkgs = search.get_pkgs_by_scope([{"vendor": "angular", "name": "cdk"}])
    assert not scoped_pkgs

    scoped_pkgs = search.get_pkgs_by_scope(
        [
            {"vendor": "angular", "name": "cdk"},
            {
                "vendor": "",
                "purl": "pkg:npm/parse5@5.1.0",
                "name": "parse5",
                "scope": "required",
            },
        ],
    )
    assert scoped_pkgs == {"required": ["pkg:npm/parse5@5.1.0"]}

    scoped_pkgs = search.get_pkgs_by_scope(
        [
            {"vendor": "angular", "name": "cdk"},
            {
                "vendor": "",
                "purl": "pkg:npm/parse5@5.1.0",
                "name": "parse5",
                "scope": "required",
            },
            {"vendor": "angular-devkit", "name": "build-webpack", "scope": "optional"},
        ],
    )
    assert scoped_pkgs == {
        "required": ["pkg:npm/parse5@5.1.0"],
        "optional": ["angular-devkit:build-webpack"],
    }


def test_pkg_to_locator_prefers_purl():
    loc, orig = search._pkg_to_locator({"purl": "pkg:npm/a@1.0.0", "cpe": "cpe:2.3:a:x:a:1.0.0"})
    assert loc == {"purl": "pkg:npm/a@1.0.0"}
    assert orig == "pkg:npm/a@1.0.0"


def test_pkg_to_locator_falls_back_to_cpe_and_url():
    loc, _ = search._pkg_to_locator({"cpe": "cpe:2.3:a:x:a:1.0.0"})
    assert loc == {"cpe": "cpe:2.3:a:x:a:1.0.0"}
    loc, _ = search._pkg_to_locator({"url": "https://example.com"})
    assert loc == {"url": "https://example.com"}
    loc, _ = search._pkg_to_locator({"name": "lonely"})
    assert loc is None


def test_find_vulns_batched_skips_versionless_purls(monkeypatch):
    """The versionless-purl skip (#465) must be preserved in the batched path."""
    searched = []

    def fake_batched(locators, **kwargs):
        searched.extend(locators)
        return iter([])  # no results

    monkeypatch.setattr(search, "search_packages_batched", fake_batched)
    pkgs = [
        {"purl": "pkg:npm/hasversion@1.0.0", "version": "1.0.0"},
        {"purl": "pkg:npm/noversion", "version": None},
        {"cpe": "cpe:2.3:a:vendor:pkg:1.0.0"},
    ]
    search.find_vulns_batched(pkgs)
    # Only the versioned purl and cpe should reach the search layer
    assert len(searched) == 2
    assert {"purl": "pkg:npm/hasversion@1.0.0"} in searched
    assert {"cpe": "cpe:2.3:a:vendor:pkg:1.0.0"} in searched


def test_find_vulns_skips_components_whose_version_is_not_a_package_version(monkeypatch):
    """blint states, per component, when its version is the .NET assembly
    version or the PE file version rather than the package version the
    advisories name. Such a component is not searched (an assembly version
    must never be matched as a package version); the control beside it
    proves the search ran for a component without the property."""
    searched = []

    def fake_batched(locators, **kwargs):
        searched.extend(locators)
        return iter([])  # no results

    monkeypatch.setattr(search, "search_packages_batched", fake_batched)
    assembly = {
        "purl": "pkg:nuget/Newtonsoft.Json@13.0.0.0",
        "version": "13.0.0.0",
        "properties": [{"name": "internal:version_source", "value": "assembly_version"}],
    }
    file_version = {
        "purl": "pkg:generic/Other@1.2.3.4",
        "version": "1.2.3.4",
        "properties": [{"name": "internal:version_source", "value": "version_info"}],
    }
    plain = {"purl": "pkg:nuget/Matched@2.0.0", "version": "2.0.0"}
    package_version = {
        "purl": "pkg:nuget/Named@3.0.0",
        "version": "3.0.0",
        "properties": [{"name": "internal:version_source", "value": "package_version"}],
    }
    search.find_vulns("nuget", [assembly, file_version, plain, package_version])
    assert [loc["purl"] for loc in searched] == [
        "pkg:nuget/matched@2.0.0",
        "pkg:nuget/named@3.0.0",
    ]


def test_version_info_is_skipped_whatever_the_purl():
    """The property is read as written, with no inference from the purl
    type: blint 4.2.0 writes package_version for a source BOM hit, so a
    version_info component is a file version even with a pkg:nuget purl."""
    version_info = [{"name": "internal:version_source", "value": "version_info"}]
    for purl in ("pkg:nuget/Foo@2.3.4", "pkg:nuget/Foo", "pkg:generic/Foo@1.2.3.4"):
        assert search.version_source_not_package({"purl": purl, "properties": version_info})
    assert not search.version_source_not_package(
        {
            "purl": "pkg:nuget/Foo@2.3.4",
            "properties": [{"name": "internal:version_source", "value": "package_version"}],
        }
    )


def test_version_source_not_package_reads_only_the_property():
    assert search.version_source_not_package(
        {"properties": [{"name": "internal:version_source", "value": "deployment_identity"}]}
    )
    assert not search.version_source_not_package(
        {"properties": [{"name": "internal:version_source", "value": "package_version"}]}
    )
    assert not search.version_source_not_package({"purl": "pkg:npm/x@1.0.0"})
    assert not search.version_source_not_package({"properties": "not a list"})


# ---------------------------------------------------------------------------
# T4 — canonicalize purls before search
# ---------------------------------------------------------------------------


def test_canonicalize_search_purl_lowercases_npm():
    """npm purls are lowercased so mixed-case SBOM purls match vdb entries.
    Scoped packages have @ encoded as %40 per the purl spec."""
    assert search.canonicalize_search_purl("pkg:npm/Lodash@4.17.20") == "pkg:npm/lodash@4.17.20"
    assert (
        search.canonicalize_search_purl("pkg:npm/@Angular/Core@15.0.0")
        == "pkg:npm/%40angular/core@15.0.0"
    )


def test_canonicalize_search_purl_preserves_maven_case():
    """Maven artifact IDs are case-sensitive and must not be lowercased."""
    original = "pkg:maven/org.springframework/spring-core@5.3.20"
    assert search.canonicalize_search_purl(original) == original


def test_canonicalize_search_purl_preserves_os_qualifiers():
    """OS/container distro qualifiers survive canonicalisation untouched."""
    original = "pkg:deb/debian/curl@7.88.1?arch=amd64&distro=debian-12"
    assert search.canonicalize_search_purl(original) == original


def test_canonicalize_search_purl_lowercases_github():
    """GitHub purls: user/repo are case-insensitive and get lowercased."""
    assert (
        search.canonicalize_search_purl("pkg:github/User/Repo@v1.0.0")
        == "pkg:github/user/repo@v1.0.0"
    )


def test_canonicalize_search_purl_noop_for_already_canonical():
    """Already-canonical purls are returned as-is."""
    assert search.canonicalize_search_purl("pkg:npm/lodash@4.17.20") == "pkg:npm/lodash@4.17.20"


def test_find_vulns_batched_two_pass_hydration(monkeypatch):
    """Pass 1 (with_data=False) finds matches; pass 2 hydrates via
    get_cve_data_batched using the index hits from pass 1 (no re-query)."""
    hydrate_calls = []

    def fake_batched(locators, batch_size=50, with_data=False, **kwargs):
        assert with_data is False  # pass 1 is always lightweight
        yield [
            {
                "locator": locators[0],
                "result_count": 1,
                "results": [{"cve_id": "X", "vers": "1.0", "purl_prefix": "pkg:npm/a"}],
            },
            {"locator": locators[1], "result_count": 0, "results": []},
        ]

    def fake_hydrate(db_conn, hits, search_str):
        hydrate_calls.append((search_str, hits))
        return iter([{"cve_id": "CVE-2024-1", "matched_by": search_str}])

    monkeypatch.setattr(search, "search_packages_batched", fake_batched)
    monkeypatch.setattr(search, "get_cve_data_batched", fake_hydrate)
    monkeypatch.setattr(vsearch, "CUSTOM_DATA_CACHE", [])
    monkeypatch.setattr(vdb_db, "get", lambda read_only=True: (None, None))

    pkgs = [
        {"purl": "pkg:npm/matched@1.0.0", "version": "1.0.0"},
        {"purl": "pkg:npm/nomatch@1.0.0", "version": "1.0.0"},
    ]
    results = search.find_vulns_batched(pkgs)
    assert results == [{"cve_id": "CVE-2024-1", "matched_by": "pkg:npm/matched@1.0.0"}]
    # Only the matched purl was hydrated, and the index hit was passed through
    assert len(hydrate_calls) == 1
    assert hydrate_calls[0][0] == "pkg:npm/matched@1.0.0"


def test_find_vulns_uses_batched_path_by_default(monkeypatch):
    """With the default search order, the batched path is used."""
    called = []

    def fake_batched(expanded_list, filters=None, coverage_sink=None):
        called.append("batched")
        return []

    monkeypatch.setattr(search, "find_vulns_batched", fake_batched)
    search.find_vulns(None, [{"purl": "pkg:npm/a@1.0.0", "version": "1.0.0"}])
    assert called == ["batched"]


def test_find_vulns_falls_back_to_serial_for_fuzzy(monkeypatch):
    """Fuzzy search always uses the serial path, not the batched one."""
    serial_calls = []
    batched_calls = []

    def fake_search_expanded(pkg, fuzzy_search, search_order, filters=None, coverage_sink=None):
        serial_calls.append(pkg)
        return []

    def fake_batched(expanded_list, filters=None, coverage_sink=None):
        batched_calls.append(expanded_list)
        return []

    monkeypatch.setattr(search, "search_expanded", fake_search_expanded)
    monkeypatch.setattr(search, "find_vulns_batched", fake_batched)
    search.find_vulns(None, [{"purl": "pkg:npm/a@1.0.0", "version": "1.0.0"}], fuzzy_search=True)
    assert serial_calls  # serial path was used
    assert not batched_calls  # batched path was NOT used


def _fuzzy_rows(monkeypatch, alternative):
    """Make the first search miss and the one for ``alternative`` answer
    with a row whose matched_by is its own search term, as the database
    search sets it. Returns the list of terms searched."""
    terms = []

    def fake_search_by_any(term, with_data=False, filters=None):
        terms.append(term)
        return [{"cve_id": "CVE-1", "matched_by": term}] if term == alternative else []

    monkeypatch.setattr(search, "search_by_any", fake_search_by_any)
    return terms


@pytest.mark.parametrize(
    ("pkg", "expected"),
    [
        # A component with a purl keeps it, as the BOM spells it.
        (
            {"name": "pkg:npm/lodash", "version": "4.17.20", "purl": "pkg:npm/Zzz@1.0"},
            "pkg:npm/Zzz@1.0",
        ),
        # Without a purl a bom-ref that is one names it, never the
        # alternative search term.
        (
            {
                "name": "pkg:npm/lodash",
                "version": "4.17.20",
                "bom-ref": "pkg:npm/own@1",
                "cpe": "cpe:x",
            },
            "pkg:npm/own@1",
        ),
        # Otherwise the identity built from its name and version does.
        (
            {"name": "pkg:npm/lodash", "version": "4.17.20", "bom-ref": "ref-1", "cpe": "cpe:x"},
            "pkg:generic/pkg:npm/lodash@4.17.20",
        ),
        # With no purl, purl bom-ref, CPE or URL nothing names it.
        ({"name": "pkg:npm/lodash", "version": "4.17.20"}, ""),
    ],
)
def test_a_fuzzy_match_never_records_the_search_term_as_the_component(monkeypatch, pkg, expected):
    terms = _fuzzy_rows(monkeypatch, "pkg:npm/lodash@4.17.20")
    rows = search.search_expanded(pkg, True, "pcu")
    assert "pkg:npm/lodash@4.17.20" in terms  # positive control: the fuzzy search ran
    assert [row["matched_by"] for row in rows] == [expected]
    assert rows[0]["match_via"] == "fuzzy"


# ---------------------------------------------------------------------------
# T6 — push-down filters (vdb filters= argument)
# ---------------------------------------------------------------------------


def test_build_search_filters_exclude_malware_unconditional():
    """exclude_malware works on the default DB and is always pushed down."""
    filters = search.build_search_filters({"exclude_malware": True})
    assert filters == {"exclude_malware": True}


def test_build_search_filters_malware_only_unconditional():
    filters = search.build_search_filters({"malware_only": True})
    assert filters == {"malware_only": True}


def test_build_search_filters_empty_when_nothing_set():
    """No options -> empty dict -> parity with the unfiltered path."""
    assert search.build_search_filters({}) == {}
    assert search.build_search_filters(None) == {}


def test_build_search_filters_severity_only_when_extended_metadata(monkeypatch):
    """severity_threshold is gated behind the extended-metadata check so the
    default DB is never silently under-reported."""
    monkeypatch.setattr(search, "_extended_metadata_available", lambda: True)
    filters = search.build_search_filters({"severity": "high"})
    assert filters == {"severity_threshold": "high"}


def test_build_search_filters_severity_omitted_without_extended_metadata(monkeypatch):
    """On the default DB, severity is NOT pushed down (safe no-op)."""
    monkeypatch.setattr(search, "_extended_metadata_available", lambda: False)
    filters = search.build_search_filters({"severity": "high"})
    assert filters == {}


def test_build_search_filters_reads_attributes_from_object(monkeypatch):
    """VdrAnalysisKV exposes attributes, not dict keys."""
    monkeypatch.setattr(search, "_extended_metadata_available", lambda: True)

    class Opts:
        severity = "critical"
        exclude_malware = True

    filters = search.build_search_filters(Opts())
    assert filters == {"exclude_malware": True, "severity_threshold": "critical"}


def test_filters_reach_search_packages_batched_not_hydration(monkeypatch):
    """filters must reach pass-1 search_packages_batched (and the custom-data
    search_by_purl_like) and must NEVER be passed to get_cve_data_batched."""
    batched_kwargs = {}
    hydrate_calls = []

    def fake_batched(locators, batch_size=50, with_data=False, **kwargs):
        batched_kwargs.update(kwargs)
        batched_kwargs.setdefault("calls", 0)
        batched_kwargs["calls"] += 1
        yield [
            {
                "locator": locators[0],
                "result_count": 1,
                "results": [{"cve_id": "MAL-1", "vers": "1.0", "purl_prefix": "pkg:npm/a"}],
            },
        ]

    def fake_hydrate(db_conn, hits, search_str):
        # get_cve_data_batched must take NO filters kwarg
        hydrate_calls.append(search_str)
        return iter([{"cve_id": "MAL-1", "matched_by": search_str}])

    monkeypatch.setattr(search, "search_packages_batched", fake_batched)
    monkeypatch.setattr(search, "get_cve_data_batched", fake_hydrate)
    monkeypatch.setattr(vsearch, "CUSTOM_DATA_CACHE", [])
    monkeypatch.setattr(vdb_db, "get", lambda read_only=True: (None, None))

    filters = {"exclude_malware": True}
    search.find_vulns_batched([{"purl": "pkg:npm/a@1.0.0", "version": "1.0.0"}], filters)
    # filters reached pass 1
    assert batched_kwargs.get("filters") == filters
    # hydration was invoked without a filters argument (positional signature)
    assert hydrate_calls
    sig = inspect.signature(fake_hydrate)
    assert "filters" not in sig.parameters


def test_exclude_malware_filter_drops_malware_rows(monkeypatch):
    """With exclude_malware pushed down, a term whose only hit is malware yields
    result_count 0 and is therefore not hydrated."""
    hydrate_calls = []

    def fake_batched(locators, batch_size=50, with_data=False, **kwargs):
        # Simulate vdb filtering the malware hit out in pass 1.
        yield [
            {"locator": locators[0], "result_count": 0, "results": []},
        ]

    def fake_hydrate(db_conn, hits, search_str):
        hydrate_calls.append(search_str)
        return iter([])

    monkeypatch.setattr(search, "search_packages_batched", fake_batched)
    monkeypatch.setattr(search, "get_cve_data_batched", fake_hydrate)
    monkeypatch.setattr(vsearch, "CUSTOM_DATA_CACHE", [])
    monkeypatch.setattr(vdb_db, "get", lambda read_only=True: (None, None))

    results = search.find_vulns_batched(
        [{"purl": "pkg:npm/a@1.0.0", "version": "1.0.0"}], {"exclude_malware": True}
    )
    assert results == []
    assert hydrate_calls == []  # nothing to hydrate after filtering


def test_no_filters_is_parity_with_none(monkeypatch):
    """An empty filters dict and None must behave identically (no kwargs reach
    get_cve_data_batched; pass 1 receives an empty/None filters value)."""
    seen_filters = []

    def fake_batched(locators, batch_size=50, with_data=False, **kwargs):
        seen_filters.append(kwargs.get("filters"))
        yield [
            {
                "locator": locators[0],
                "result_count": 1,
                "results": [{"cve_id": "CVE-1", "vers": "1.0", "purl_prefix": "pkg:npm/a"}],
            },
        ]

    def fake_hydrate(db_conn, hits, search_str):
        return iter([{"cve_id": "CVE-1", "matched_by": search_str}])

    monkeypatch.setattr(search, "search_packages_batched", fake_batched)
    monkeypatch.setattr(search, "get_cve_data_batched", fake_hydrate)
    monkeypatch.setattr(vsearch, "CUSTOM_DATA_CACHE", [])
    monkeypatch.setattr(vdb_db, "get", lambda read_only=True: (None, None))

    pkgs = [{"purl": "pkg:npm/a@1.0.0", "version": "1.0.0"}]
    none_results = search.find_vulns_batched(pkgs)
    empty_results = search.find_vulns_batched(pkgs, {})
    assert none_results == empty_results
    assert seen_filters == [None, {}]


def test_filters_reach_search_expanded_search_logic(monkeypatch):
    """In the serial path, filters must reach each search_logic call."""
    logic_calls = []

    def fake_logic(term, with_data=False, filters=None, **kwargs):
        logic_calls.append({"term": term, "filters": filters})
        return []

    monkeypatch.setattr(search, "search_by_any", fake_logic)
    search.search_expanded(
        {"purl": "pkg:npm/a@1.0.0", "version": "1.0.0", "name": "a"},
        False,
        None,
        {"exclude_malware": True},
    )
    assert logic_calls
    assert all(c["filters"] == {"exclude_malware": True} for c in logic_calls)


def test_search_guarding_coverage_warns_instead_of_raising(monkeypatch, caplog):
    """A shard coverage gap on a single-purl search must not abort the scan:
    the guard warns naming the purl type and answers no results, which the
    caller reports as not assessed."""
    import logging

    from vdb.lib.search import ShardCoverageError

    from analysis_lib import search as search_mod

    monkeypatch.setattr(search_mod, "_WARNED_UNCOVERED_TYPES", set())
    calls = []

    def raising_logic(term, **kwargs):
        calls.append(term)
        raise ShardCoverageError(
            f"no local shard serves purl type 'mysterytype': {term} cannot be "
            "answered by this database."
        )

    with caplog.at_level(logging.WARNING, logger="depscan.analysis_lib"):
        result = search_mod.search_guarding_coverage(
            raising_logic, "pkg:mysterytype/mystery@1.0.0", with_data=True
        )
    # Positive control: the guarded search ran and raised inside the stub.
    assert calls == ["pkg:mysterytype/mystery@1.0.0"]
    assert result == []
    messages = " ".join(r.getMessage() for r in caplog.records)
    assert "'mysterytype'" in messages
    assert "NOT assessed" in messages
    assert "this is not a clean result" in messages
    # A second component of the same type is still left out, but the type is
    # not warned about again.
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="depscan.analysis_lib"):
        again = search_mod.search_guarding_coverage(
            raising_logic, "pkg:mysterytype/other@2.0.0", with_data=True
        )
    assert again == []
    assert len(calls) == 2
    assert not caplog.records


def test_search_guarding_coverage_is_quiet_for_a_reported_type(monkeypatch, caplog):
    """A type the shard coverage report already warned about is not warned
    about again by the search; an unreported type still is."""
    import logging

    from vdb.lib.search import ShardCoverageError

    from analysis_lib import search as search_mod

    monkeypatch.setattr(search_mod, "_WARNED_UNCOVERED_TYPES", set())
    search_mod.mark_uncovered_types_reported(["swift"])

    def raising_logic(term, **kwargs):
        raise ShardCoverageError(f"no local shard serves {term}")

    with caplog.at_level(logging.DEBUG, logger="depscan.analysis_lib"):
        assert search_mod.search_guarding_coverage(raising_logic, "pkg:swift/a@1.0.0") == []
        assert search_mod.search_guarding_coverage(raising_logic, "pkg:pub/b@1.0.0") == []
    swift = [r for r in caplog.records if "'swift'" in r.getMessage()]
    pub = [r for r in caplog.records if "'pub'" in r.getMessage()]
    assert [r.levelname for r in swift] == ["DEBUG"]
    # Positive control: an unreported type still warns.
    assert [r.levelname for r in pub] == ["WARNING"]


def test_search_guarding_coverage_passes_results_through():
    from analysis_lib import search as search_mod

    sentinel = [{"cve_id": "CVE-1"}]
    assert (
        search_mod.search_guarding_coverage(
            lambda term, **kwargs: sentinel, "pkg:pypi/requests@2.32.1"
        )
        is sentinel
    )


@pytest.mark.parametrize("search_order", [None, "pcu", "cpu"])
def test_a_go_standard_library_without_a_purl_is_searched_by_purl_and_by_cpe(
    monkeypatch, search_order
):
    """cdxgen writes the standard library of a Go project with the Go CPE and
    no purl. The Go database knows it by purl and the NVD by CPE, and each
    has advisories that the other lacks. For one that both have, the NVD's row
    is kept, because the Go database states no severity."""
    ref = "pkg:golang/stdlib@v1.25.6"
    cpe = "cpe:2.3:a:golang:go:1.25.6:*:*:*:*:*:*:*"
    answers = {ref: ["CVE-BOTH", "CVE-GO"], cpe: ["CVE-BOTH", "CVE-NVD"]}

    def rows(term, **kwargs):
        return [
            {"cve_id": cve, "matched_by": term, "found_with": term}
            for cve in answers.get(term, [])
        ]

    def fake_batched(locators, **kwargs):
        yield [
            {"locator": loc, "result_count": 1, "results": rows(search._locator_term(loc))}
            for loc in locators
        ]

    monkeypatch.setattr(search, "search_packages_batched", fake_batched)
    monkeypatch.setattr(search, "get_cve_data_batched", lambda conn, hits, term: hits)
    for name in ("search_by_any", "search_by_purl_like", "search_by_cpe_like"):
        monkeypatch.setattr(search, name, rows)
    monkeypatch.setattr(vsearch, "CUSTOM_DATA_CACHE", [])
    monkeypatch.setattr(vdb_db, "get", lambda read_only=True: (None, None))

    stdlib = {"name": "stdlib", "version": "v1.25.6", "bom-ref": ref, "cpe": cpe}
    results, _, _ = search.find_vulns("go", [stdlib], search_order=search_order)

    assert sorted((r["cve_id"], r["matched_by"], r["found_with"]) for r in results) == [
        ("CVE-BOTH", ref, cpe),
        ("CVE-GO", ref, ref),
        ("CVE-NVD", ref, cpe),
    ]


def test_only_a_go_standard_library_without_a_purl_is_listed_twice():
    packages = [
        {
            "name": "stdlib",
            "purl": "pkg:golang/stdlib@1.25.6",
            "bom-ref": "pkg:golang/stdlib@1.25.6",
        },
        {
            "name": "other",
            "bom-ref": "pkg:golang/example.com/other@v1.0.0",
            "cpe": "cpe:2.3:a:o:o",
        },
        {"name": "stdlib", "cpe": "cpe:2.3:a:golang:go:1.25.6"},
    ]
    assert search._with_go_stdlib_purls(packages) == packages


@pytest.mark.parametrize("search_order", [None, "purl"])
@pytest.mark.parametrize(
    "listed, answered",
    [
        # The advisory is filed under the variant, the BOM names the root module.
        (["core@1.0"], [("CVE-JVM", "core@1.0")]),
        (["core@1.0?type=jar"], [("CVE-JVM", "core@1.0?type=jar")]),
        (["core-jvm@1.0"], [("CVE-JVM", "core-jvm@1.0")]),
        # Nothing is reported twice when the BOM lists both.
        (["core@1.0", "core-jvm@1.0"], [("CVE-JVM", "core-jvm@1.0")]),
        # The advisory is filed under the root module.
        (["root-jvm@1.0"], [("CVE-ROOT", "root-jvm@1.0")]),
        # The root module's own rows leave this version out.
        (["fixed@1.0"], []),
        # Another version, and names without a sibling in the database.
        (["core@2.0"], []),
        (["tool-jvm@1.0", "tool-js@1.0"], []),
    ],
)
def test_a_multiplatform_library_is_searched_under_both_names(
    monkeypatch, search_order, listed, answered
):
    group = "pkg:maven/org.acme/"
    rows = {
        "core-jvm@1.0": "CVE-JVM",
        "root@1.0": "CVE-ROOT",
        "fixed-jvm@1.0": "CVE-FIXED",
        "fixed@0.9": "CVE-FIXED",
    }

    def found(term, **kwargs):
        name = term.removeprefix(group).partition("?")[0]
        return [
            {"cve_id": cve, "matched_by": term, "purl_prefix": group + spelled.split("@")[0]}
            for spelled, cve in rows.items()
            if name in (spelled, spelled.split("@")[0])
        ]

    def fake_batched(locators, **kwargs):
        yield [
            {"locator": loc, "result_count": len(hits), "results": hits}
            for loc in locators
            for hits in [found(loc["purl"])]
        ]

    monkeypatch.setattr(search, "search_packages_batched", fake_batched)
    monkeypatch.setattr(search, "get_cve_data_batched", lambda conn, hits, term: hits)
    monkeypatch.setattr(search, "search_by_purl_like", found)
    monkeypatch.setattr(vsearch, "CUSTOM_DATA_CACHE", [])
    monkeypatch.setattr(vdb_db, "get", lambda read_only=True: (None, None))

    packages = [
        {"name": name.split("@")[0], "version": name.split("@")[1][:3], "purl": group + name}
        for name in listed
    ]
    results, _, _ = search.find_vulns("java", packages, search_order=search_order)

    assert [(r["cve_id"], r["matched_by"]) for r in results] == [
        (cve, group + name) for cve, name in answered
    ]
    for row in results:
        direct = row["purl_prefix"] == row["matched_by"].split("@")[0]
        assert via_of(row["matched_by"], row["purl_prefix"]) == ("direct" if direct else "folded")
