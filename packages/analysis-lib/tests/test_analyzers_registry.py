"""The analyzer registry: its invariants and the schema it generates."""

import pytest

from analysis_lib import analyzers
from analysis_lib.analyzers import (
    AnalyzerSpec,
    Registry,
    RunSpec,
    default,
)


def _spec(name, *, check=None, capability=None):
    return AnalyzerSpec(
        name=name,
        check=check,
        capability=capability,
        issue=1,
        implemented=True,
        run=RunSpec(),
    )


def test_the_registry_refuses_duplicate_names():
    with pytest.raises(ValueError, match="two analyzers are named probe"):
        Registry((_spec("probe", capability="probe:one"), _spec("probe", capability="probe:two")))


def test_the_registry_refuses_duplicate_capabilities():
    with pytest.raises(ValueError, match="both carry the capability probe"):
        Registry(
            (_spec("probe", capability="probe"), _spec("probe2", capability="probe")),
        )


def test_the_registry_refuses_a_check_served_twice_with_one_capability():
    """Two analyzers with the same check and the same capability would be
    indistinguishable to every reader of either key."""
    with pytest.raises(ValueError, match="both carry the capability probe"):
        Registry(
            (
                _spec("probe", check="probe", capability="probe"),
                _spec("probe2", check="probe", capability="probe"),
            ),
        )


def test_a_check_may_be_served_by_several_analyzers():
    registry = Registry(
        (
            _spec("atom", check="reachability", capability="reachability"),
            _spec("rusi", check="reachability", capability="reachability:rust"),
        ),
    )
    assert registry.check_specs("reachability") == (
        registry.by_name("atom"),
        registry.by_name("rusi"),
    )
    with pytest.raises(ValueError, match="all serve the check reachability"):
        registry.by_check("reachability")


def test_a_spec_is_frozen():
    spec = default().by_name("atom")
    assert spec is not None
    with pytest.raises(Exception):
        setattr(spec, "name", "other")


def test_the_shipped_registry_lists_every_analyzer_in_order():
    assert default().names == (
        "vdb",
        "atom",
        "rusi",
        "golem",
        "kosi",
        "dosai",
        "license",
        "cdxgen",
        "tracebom",
        "cdx-audit",
        "blint",
        "memory-safety",
        "mobile",
        "code",
        "crypto",
    )


def test_the_reachability_and_evidence_groups():
    assert default().reachability_names() == ("atom", "rusi", "golem", "kosi", "dosai")
    assert default().evidence_names() == ("cdxgen", "tracebom", "cdx-audit", "blint")


def test_the_check_lists():
    assert default().checks() == (
        "vulnerabilities",
        "reachability",
        "license",
        "supply-chain",
        "binary",
        "memory-safety",
        "mobile",
        "code",
        "crypto",
    )
    assert default().implemented_checks() == (
        "vulnerabilities",
        "reachability",
        "license",
        "supply-chain",
        "binary",
    )
    assert default().unassessed_checks() == ("memory-safety", "mobile", "code", "crypto")


def test_the_doctor_rows_in_the_doctors_order():
    assert [row[0] for row in analyzers.capability_rows()] == [
        "vulnerabilities",
        "reachability",
        "reachability:rust",
        "reachability:go",
        "reachability:kotlin",
        "reachability:dotnet",
        "license",
        "mcp",
        "supply-chain",
        "binary",
        "memory-safety",
        "memory-safety:c",
        "mobile",
        "mobile:android",
        "code",
        "crypto",
    ]


def test_the_decisions_schema_enum_is_generated():
    """The checked-in decisions schema file carries the enum the registry
    generates: a hand-edited enum fails here."""
    path = analyzers.__file__.rsplit("/", 1)[0] + "/findings/schemas/depscan-decisions.schema.json"
    with open(path, encoding="utf-8") as fp:
        schema_text = fp.read()
    assert analyzers.decisions_schema_text(schema_text) == schema_text


def test_the_generated_enum_follows_the_registry():
    schema_text = (
        '"capability": {\n            "type": "string",\n            "enum": '
        '["vulnerabilities"],\n            "description": "intro. old names are refused."\n'
        '          },\n'
    )
    updated = analyzers.decisions_schema_text(schema_text, default())
    assert '"enum": ["vulnerabilities", "reachability", "license", "supply-chain", "binary"]' in updated
    assert "memory-safety, mobile, code and crypto are not assessed" in updated
    probe = Registry(
        default().specs + (_spec("probe", check="probe", capability="probe:other"),)
    )
    updated = analyzers.decisions_schema_text(schema_text, probe)
    assert '"enum": ["vulnerabilities", "reachability", "license", "supply-chain", "binary", "probe"]' in updated
    with pytest.raises(ValueError):
        analyzers.decisions_schema_text('{"capability": {"enum": []}}', default())


def test_findings_converters_resolve_from_the_named_modules():
    registry = default()
    blint = registry.by_name("blint")
    cdx_audit = registry.by_name("cdx-audit")
    cdxgen = registry.by_name("cdxgen")
    assert blint is not None and cdx_audit is not None and cdxgen is not None
    convert = analyzers.import_findings_converter(blint)
    assert convert is not None and convert.__name__ == "findings_from_blint_records"
    convert = analyzers.import_findings_converter(cdx_audit)
    assert convert is not None and convert.__name__ == "findings_from_cdx_audit_records"
    assert analyzers.import_findings_converter(cdxgen) is None
    with pytest.raises(ValueError, match="no findings converter module"):
        analyzers.import_findings_converter(
            AnalyzerSpec(
                name="ghost",
                check=None,
                capability=None,
                issue=None,
                implemented=True,
                findings="findings_from_nowhere",
            )
        )
