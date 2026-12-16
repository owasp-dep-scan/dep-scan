"""The analyzer registry: its invariants and the schema it generates."""

from dataclasses import replace

import pytest

from analysis_lib import analyzers
from analysis_lib.analyzers import (
    AnalyzerSpec,
    Budget,
    CapabilityDeclaration,
    ProfileConfig,
    Registry,
    RunSpec,
    default,
)


def _spec(name, *, check=None, capability=None, implemented=True):
    return AnalyzerSpec(
        name=name,
        check=check,
        capability=capability,
        issue=1,
        implemented=implemented,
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


def test_a_check_with_one_implemented_analyzer_is_implemented():
    """A check is assessed when any analyzer serving it is implemented, so a
    partly implemented check lands in exactly one of the two lists."""
    registry = Registry(
        (
            _spec("done", check="mixed", capability="mixed"),
            _spec("todo", check="mixed", capability="mixed:later", implemented=False),
            _spec("none", check="planned", capability="planned", implemented=False),
        ),
    )
    assert registry.implemented_checks() == ("mixed",)
    assert registry.unassessed_checks() == ("planned",)
    reordered = Registry(tuple(reversed(registry.specs)))
    assert reordered.implemented_checks() == ("mixed",)
    assert reordered.unassessed_checks() == ("planned",)


def test_a_spec_is_frozen():
    spec = default().by_name("atom")
    assert spec is not None
    with pytest.raises(Exception):
        setattr(spec, "name", "other")


def test_the_mappings_of_a_spec_are_read_only():
    """Writing into a mapping read from a spec would change the shared
    registry for every later caller; each mapping refuses the write."""
    cdx_audit = default().by_name("cdx-audit")
    atom = default().by_name("atom")
    assert cdx_audit is not None and atom is not None
    with pytest.raises(TypeError):
        cdx_audit.run.audit_packs["source"] = ("other",)  # type: ignore[index]
    with pytest.raises(TypeError):
        atom.profiles["research"] = ProfileConfig(analyzer="other")  # type: ignore[index]
    with pytest.raises(TypeError):
        atom.axes["reach"] = "usage"  # type: ignore[index]
    with pytest.raises(TypeError):
        atom.budget["ci"] = Budget(minutes=1)  # type: ignore[index]
    assert cdx_audit.run.audit_packs["source"] == (
        "package-integrity",
        "dependency-source",
        "ci-permission",
    )
    assert atom.profiles["research"].analyzer == "SemanticReachability"


def test_a_spec_copies_the_mappings_it_is_given():
    """A caller that keeps the dict it built a spec from cannot change the
    spec through it either."""
    packs = {"source": ("one",)}
    budget = {"ci": Budget(minutes=5)}
    spec = AnalyzerSpec(
        name="probe",
        check=None,
        capability=None,
        issue=None,
        implemented=True,
        run=RunSpec(audit_packs=packs),
        budget=budget,
    )
    packs["source"] = ("two",)
    budget["research"] = Budget(minutes=60)
    assert spec.run.audit_packs["source"] == ("one",)
    assert dict(spec.budget) == {"ci": Budget(minutes=5)}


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
        "saasbom",
        "aibom",
        "blint",
        "crypto",
        "memory-safety",
        "mobile",
        "code",
    )


def test_the_reachability_and_evidence_groups():
    assert default().reachability_names() == ("atom", "rusi", "golem", "kosi", "dosai")
    assert default().evidence_names() == (
        "cdxgen",
        "tracebom",
        "cdx-audit",
        "blint",
        "crypto",
        "memory-safety",
    )


def test_the_check_lists():
    assert default().checks() == (
        "vulnerabilities",
        "reachability",
        "license",
        "supply-chain",
        "services",
        "ai",
        "binary",
        "crypto",
        "memory-safety",
        "mobile",
        "code",
    )
    assert default().implemented_checks() == (
        "vulnerabilities",
        "reachability",
        "license",
        "supply-chain",
        "services",
        "ai",
        "binary",
        "crypto",
        "memory-safety",
    )
    assert default().unassessed_checks() == ("mobile", "code")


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
        "services",
        "ai",
        "binary",
        "crypto",
        "memory-safety",
        "mobile",
        "mobile:android",
        "code",
    ]


def test_a_declaration_that_repeats_an_analyzer_capability_is_refused():
    declarations = (
        CapabilityDeclaration(
            capability="reachability:go", after="reachability", description="twin", issue=1
        ),
    )
    with pytest.raises(ValueError, match="reachability:go is declared beside the analyzers"):
        analyzers.capability_rows(default(), declarations)


def test_a_capability_declared_twice_is_refused():
    declaration = CapabilityDeclaration(
        capability="extra", after="license", description="extra", issue=1
    )
    with pytest.raises(ValueError, match="extra is declared twice"):
        analyzers.capability_rows(default(), (declaration, declaration))


def test_a_declaration_after_a_missing_capability_is_refused():
    """A declaration whose ``after`` names no analyzer row would otherwise
    be dropped from the doctor's table without a word."""
    declarations = (
        CapabilityDeclaration(capability="extra", after="no-such-row", description="x", issue=1),
    )
    with pytest.raises(ValueError, match="after no-such-row, which no analyzer carries"):
        analyzers.capability_rows(default(), declarations)


def test_the_shipped_declarations_are_valid_and_each_appears_once():
    names = [row[0] for row in analyzers.capability_rows()]
    assert len(names) == len(set(names))
    for declaration in analyzers.CAPABILITY_DECLARATIONS:
        assert names.index(declaration.capability) > names.index(declaration.after)


def test_the_decisions_schema_enum_is_generated():
    """The checked-in decisions schema file carries the enum the registry
    generates: a hand-edited enum fails here."""
    from analysis_lib.findings.schemas import schema_text

    text = schema_text("depscan-decisions.schema.json")
    assert analyzers.decisions_schema_text(text) == text


def test_the_generated_enum_follows_the_registry():
    schema_text = (
        '"capability": {\n            "type": "string",\n            "enum": '
        '["vulnerabilities"],\n            "description": "intro. old names are refused."\n'
        "          },\n"
    )
    updated = analyzers.decisions_schema_text(schema_text, default())
    assert (
        '"enum": ["vulnerabilities", "reachability", "license", "supply-chain", "services", '
        '"ai", "binary", "crypto", "memory-safety"]' in updated
    )
    assert "mobile and code are not assessed" in updated
    probe = Registry(default().specs + (_spec("probe", check="probe", capability="probe:other"),))
    updated = analyzers.decisions_schema_text(schema_text, probe)
    assert (
        '"enum": ["vulnerabilities", "reachability", "license", "supply-chain", "services", "ai", "binary", '
        '"crypto", "memory-safety", "probe"]' in updated
    )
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


def test_the_registry_refuses_an_unknown_axis_or_evidence_kind():
    """An axis the exploitability model does not have, or a record kind the
    evidence schema does not list, is refused when the registry is built
    rather than skipped when a finding is graded."""
    with pytest.raises(ValueError, match="'reachability'"):
        Registry((replace(_spec("probe"), axes={"reachability": ("usage",)}),))
    with pytest.raises(ValueError, match="'guess'"):
        Registry((replace(_spec("probe"), axes={"presence": ("guess",)}),))
    with pytest.raises(ValueError, match="no evidence kind"):
        Registry((replace(_spec("probe"), axes={"presence": ()}),))


def test_one_grader_per_category():
    """Two analyzers that both grade one category would make the grade
    depend on which one the lookup found first, so the registry refuses
    them."""
    first = replace(_spec("one"), categories=("crypto",), axes={"presence": ("annotation",)})
    second = replace(_spec("two"), categories=("crypto",), axes={"presence": ("presence",)})
    with pytest.raises(ValueError, match="both grade crypto"):
        Registry((first, second))


def test_the_shipped_axis_declarations():
    """The axes each shipped analyzer can fill, from which record kinds.
    The reachability analyzers fill reach from the kinds that count as
    reached evidence, dosai also exposure and barrier, the analyzer
    categories (blint, cdx-audit, crypto) presence, and memory-safety
    presence, reach and barrier."""
    from analysis_lib.reachability import REACHED_COUNTED_KINDS

    registry = default()

    def spec(name):
        found = registry.by_name(name)
        assert found is not None, name
        return found

    def grader(category):
        found = registry.grader_for(category)
        assert found is not None, category
        return found

    for name in ("atom", "rusi", "golem", "kosi", "dosai"):
        assert set(spec(name).axes["reach"]) == set(REACHED_COUNTED_KINDS), name
    assert set(spec("dosai").axes) == {"reach", "exposure", "barrier"}
    assert grader("binary-hardening").name == "blint"
    assert grader("supply-chain").name == "cdx-audit"
    assert grader("crypto").name == "crypto"
    assert grader("memory-safety").name == "memory-safety"
    # Memory-safety also fills reach from the records that join the
    # finding's function and barrier from the linked binary's facts.
    assert grader("memory-safety").axes == {
        "presence": ("weakness", "presence"),
        "reach": ("reached-flow", "callsite", "usage"),
        "barrier": ("presence",),
    }
    assert registry.grader_for("isolation") is None
