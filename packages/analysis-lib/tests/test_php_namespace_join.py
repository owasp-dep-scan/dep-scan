"""The join that credits a PHP call to a package another project of the same
scan declares, by the autoload namespace of the class the call names."""

import json

import pytest

from analysis_lib.evidence.adapters.atom import extract
from analysis_lib.reachability import (
    attribute_atom_usages_namespace,
    composer_dev_only_purls,
    composer_namespaces,
    leave_out_test_use_of_dev_packages,
)

DOMPDF = "pkg:composer/dompdf/dompdf@v3.1.4"
OLD_DOMPDF = "pkg:composer/dompdf/dompdf@v3.1.0"
WIDGETS = "pkg:composer/acme/widgets@1.0.0"
PRO = "pkg:composer/acme/widgets-pro@1.0.0"


def _bom(**namespaces):
    return {
        "components": [
            {"purl": purl, "properties": [{"name": "internal:Namespaces", "value": value}]}
            for purl, value in namespaces.values()
        ]
    }


def _records(tmp_path, calls, file="web/report.php", method="web/report.php:<global>", own=()):
    """The atom usage records of one file whose code makes ``calls``; the
    calls in ``own`` are defined by the scanned code."""
    usages = [
        {
            "targetObj": {
                "name": "c",
                "resolvedMethod": call,
                "isExternal": call not in own,
                "lineNumber": 2,
            }
        }
        for call in (*calls, *own)
    ]
    path = tmp_path / "usages.slices.json"
    path.write_text(
        json.dumps(
            {
                "objectSlices": [
                    {"fileName": file, "fullName": method, "lineNumber": 1, "usages": usages}
                ]
            }
        ),
        encoding="utf-8",
    )
    return extract(None, usages_files=[str(path)]).records


def _join(records, own=None, **others):
    """The join for records of the project ``web``, with the BOM of each
    other project; ``own`` is the BOM of ``web`` itself."""
    boms = dict(others, **({"web": own} if own is not None else {}))
    projects = {("", "php", name): (name, composer_namespaces(bom)) for name, bom in boms.items()}
    return attribute_atom_usages_namespace(records, projects, lambda _r: ("", "php", "web"))


@pytest.mark.parametrize(
    "value, call",
    [
        ("Dompdf\\", "Dompdf\\Dompdf->loadHtml"),
        ("Dompdf\\\\", "dompdf\\dompdf->loadHtml"),
        ("Other\\,Dompdf\\", "Dompdf\\Dompdf::make"),
        ("Dompdf\\", "Dompdf\\helper"),
        ("Dompdf_", "Dompdf_Renderer->run"),
        ("PHPExcel", "PHPExcel_IOFactory->load"),
    ],
)
def test_a_call_credits_the_package_another_project_declares(tmp_path, value, call):
    records = _records(tmp_path, [call])
    joined, ambiguous = _join(records, inc=_bom(d=(DOMPDF, value)))
    assert [r.subject.purls for r in joined] == [[DOMPDF]]
    assert joined[0].id != records[0].id
    assert "the project inc declares the package" in joined[0].caveats[-1].detail
    assert ambiguous == []
    again, _ = _join(records, inc=_bom(d=(DOMPDF, value)))
    assert [r.id for r in again] == [r.id for r in joined]


def test_the_longest_namespace_answers_at_a_separator(tmp_path):
    inc = _bom(w=(WIDGETS, "Acme\\Widgets\\"), a=(DOMPDF, "Acme\\"))
    joined, _ = _join(_records(tmp_path, ["Acme\\Widgets\\Box->draw"]), inc=inc)
    assert [r.subject.purls for r in joined] == [[WIDGETS]]
    joined, _ = _join(_records(tmp_path, ["Acme\\WidgetsPro\\Box->draw"]), inc=inc)
    assert [r.subject.purls for r in joined] == [[DOMPDF]]


def test_the_own_project_answers_when_it_covers_the_call_as_specifically(tmp_path):
    records = _records(tmp_path, ["Acme\\Widgets\\Box->draw"])
    same = _bom(w=(WIDGETS, "Acme\\Widgets\\"))
    assert _join(records, own=same, inc=_bom(p=(PRO, "Acme\\Widgets\\"))) == ([], [])
    # A vaguer namespace of its own does not take the call from the better one.
    joined, _ = _join(records, own=_bom(a=(DOMPDF, "Acme\\")), inc=same)
    assert [r.subject.purls for r in joined] == [[WIDGETS]]


def test_two_purls_that_answer_are_ambiguous(tmp_path):
    records = _records(tmp_path, ["Dompdf\\Dompdf->loadHtml"])
    joined, ambiguous = _join(
        records, a=_bom(d=(DOMPDF, "Dompdf\\")), b=_bom(d=(OLD_DOMPDF, "Dompdf\\"))
    )
    assert joined == []
    assert ambiguous == [("web/report.php", "Dompdf\\Dompdf", (OLD_DOMPDF, DOMPDF))]


def test_a_class_the_scanned_code_defines_credits_nothing(tmp_path):
    calls = ["Dompdf\\Dompdf->loadHtml"]
    records = _records(tmp_path, [], own=calls)
    assert _join(records, inc=_bom(d=(DOMPDF, "Dompdf\\"))) == ([], [])


def test_a_type_atom_lists_without_a_method_credits_nothing(tmp_path):
    records = _records(tmp_path, ["Dompdf\\Color->from"])
    projects = {("", "php", "inc"): ("inc", composer_namespaces(_bom(d=(DOMPDF, "Dompdf\\"))))}

    def purls(*types):
        joined, _ = attribute_atom_usages_namespace(
            records, projects, lambda _r: ("", "php", "web"), lambda: types
        )
        return [r.subject.purls for r in joined]

    assert purls(("", "src/Color.php", "Dompdf\\Color")) == []
    # A stub in a test file and another repository's type say nothing of this code.
    assert purls(("", "tests/Color.php", "Dompdf\\Color")) == [[DOMPDF]]
    assert purls(("other", "src/Color.php", "Dompdf\\Color")) == [[DOMPDF]]


def test_a_stub_in_a_test_file_leaves_the_application_its_credit(tmp_path):
    call = "Dompdf\\Dompdf->loadHtml"
    inc = _bom(d=(DOMPDF, "Dompdf\\"))
    stub = _records(tmp_path, [], "tests/stubs/Dompdf.php", "Dompdf\\Dompdf->loadHtml", own=[call])
    application = _records(tmp_path, [call])
    test = _records(tmp_path, [call], "tests/ATest.php", "ATest->testA")

    joined, _ = _join([*stub, *application, *test], inc=inc)

    assert [r.locations[0].file for r in joined] == ["web/report.php"]


def test_the_file_level_code_of_a_test_file_credits_nothing(tmp_path):
    file = "tests/boot.php"
    records = _records(tmp_path, ["Dompdf\\Dompdf->loadHtml"], file, f"{file}:<global>")
    assert _join(records, inc=_bom(d=(DOMPDF, "Dompdf\\"))) == ([], [])


def test_code_outside_every_project_declares_nothing_of_its_own(tmp_path):
    records = _records(tmp_path, ["Dompdf\\Dompdf->loadHtml"])
    projects = {("", "php", "inc"): ("inc", composer_namespaces(_bom(d=(DOMPDF, "Dompdf\\"))))}
    joined, _ = attribute_atom_usages_namespace(
        records, projects, lambda _r: ("", "php", "outside-projects")
    )
    assert [r.subject.purls for r in joined] == [[DOMPDF]]
    assert "outside every project" in joined[0].caveats[-1].detail


def test_test_code_gives_a_dev_dependency_no_reach(tmp_path):
    records = _records(tmp_path, ["Dompdf\\Dompdf->loadHtml"], "tests/ATest.php", "T->testA")
    joined, _ = _join(records, inc=_bom(d=(DOMPDF, "Dompdf\\")))
    assert leave_out_test_use_of_dev_packages(joined, {DOMPDF}) == []
    assert leave_out_test_use_of_dev_packages(joined, set()) == joined
    application = _records(tmp_path, ["Dompdf\\Dompdf->loadHtml"], "src/A.php", "A->f")
    joined, _ = _join(application, inc=_bom(d=(DOMPDF, "Dompdf\\")))
    assert leave_out_test_use_of_dev_packages(joined, {DOMPDF}) == joined


@pytest.mark.parametrize(
    "document",
    [
        {"components": 5},
        {"components": [5, {"purl": 5}]},
        {"components": [{"purl": "pkg:composer/a/b", "properties": 5}]},
    ],
)
def test_a_malformed_bom_declares_no_namespaces(document):
    assert composer_namespaces(document) == {}
    assert composer_dev_only_purls([document]) == set()
