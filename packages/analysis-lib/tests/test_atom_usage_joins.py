"""Tests for the joins that give atom's usage records their packages.

atom's usage records name no purl. The module join credits a record to a
package only through an import specifier the record resolves, matched
against the specifiers the project's own BOM answers for; the evinse join
credits it only through an occurrence cdxgen recorded at the record's own
location. Each negative test below pins one way a record used to be
credited to a package its file never imports.
"""

import copy
import json
import tempfile
from pathlib import Path

import pytest

from analysis_lib.evidence import (
    EVIDENCE_SCHEMA_VERSION,
    Evidence,
    EvidenceLocation,
    EvidencePathNode,
    EvidenceProducer,
    EvidenceSubject,
)
from analysis_lib.evidence.adapters import evinse
from analysis_lib.evidence.adapters.atom import extract
from analysis_lib.reachability import (
    attribute_atom_usages,
    attribute_atom_usages_evinse,
    attribute_atom_usages_unique_module,
    declared_component_names,
)


def _usage(file, nodes, line=1):
    return Evidence(
        schema_version=EVIDENCE_SCHEMA_VERSION,
        id=f"ev-{file}-{line}-{len(nodes)}",
        producer=EvidenceProducer(name="atom", version="4", report_schema_version="4"),
        kind="usage",
        polarity="positive",
        subject=EvidenceSubject(purls=[]),
        source="usages.slices.json",
        locations=[EvidenceLocation(file=file, line=line, method="program")],
        path=[EvidencePathNode(**node) for node in nodes],
        caveats=[],
    )


def _component(purl, imported=None, namespaces=None):
    properties = []
    if imported is not None:
        properties.append({"name": "internal:ImportedModules", "value": imported})
    if namespaces is not None:
        properties.append({"name": "internal:Namespaces", "value": namespaces})
    return {"type": "library", "purl": purl, "name": purl, "properties": properties}


BOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "components": [
        _component("pkg:npm/tar@7.5.22", imported="tar,Parser,Header,create"),
        _component("pkg:npm/poku@4.5.0", imported="test"),
        _component("pkg:npm/%40npmcli/fs@6.0.0", imported="readFile"),
        _component("pkg:npm/%40types/node@22.0.0"),
        _component("pkg:npm/yaml@2.9.1"),
        _component("pkg:npm/yargs@18.2.0"),
        _component("pkg:npm/glob@14.0.4"),
        _component("pkg:pypi/pyyaml@6.0.2", namespaces="yaml"),
        _component("pkg:pypi/requests@2.31.0", imported="requests.Session"),
        _component("pkg:pypi/typing-extensions@4.0.0", imported="typing"),
    ],
}


def _join(records):
    names = declared_component_names([copy.deepcopy(BOM)])
    joined, _unmatched = attribute_atom_usages_unique_module(records, lambda _r: names)
    return [record.subject.purls for record in joined]


def test_the_index_holds_import_specifiers_not_member_names():
    names = declared_component_names([copy.deepcopy(BOM)])
    assert names["npm:tar"] == {"pkg:npm/tar@7.5.22"}
    assert names["npm:@npmcli/fs"] == {"pkg:npm/%40npmcli/fs@6.0.0"}
    assert names["pypi:yaml"] == {"pkg:pypi/pyyaml@6.0.2"}
    assert names["pypi:requests"] == {"pkg:pypi/requests@2.31.0"}
    # The member names cdxgen lists for npm, the bare name of a scoped
    # package, and a member of a Python import are no keys.
    for name in ("npm:create", "npm:test", "npm:Parser", "npm:fs", "npm:node", "pypi:session"):
        assert name not in names


def test_a_member_name_cdxgen_lists_for_npm_joins_nothing():
    records = [
        _usage("lib/a.js", [{"method": "Object.create", "symbol": "create"}]),
        _usage("lib/b.js", [{"method": "RegExp:test", "symbol": "test", "line": 3}]),
        _usage("lib/c.js", [{"method": "__ecma.String:test", "symbol": "test"}]),
    ]
    assert _join(records) == []


def test_a_bare_symbol_joins_nothing():
    records = [
        _usage("lib/a.js", [{"symbol": "glob"}, {"symbol": "tar", "line": 2}]),
        _usage("lib/b.js", [{"method": "FS.isMountpoint", "symbol": "isMountpoint"}]),
        _usage("app.py", [{"symbol": "requests", "line": 4}]),
    ]
    assert _join(records) == []


def test_node_builtins_and_a_dropped_scope_join_nothing():
    records = [
        _usage("lib/a.js", [{"method": "node:fs:readFileSync", "symbol": "readFileSync"}]),
        _usage("lib/b.js", [{"method": "fs:fs", "symbol": "fs"}]),
        _usage("lib/c.js", [{"method": "node:process:process", "symbol": "process"}]),
    ]
    assert _join(records) == []


def test_relative_and_file_scope_spellings_join_nothing():
    records = [
        _usage("lib/a.js", [{"method": "../core/yaml.js:parse", "symbol": "parse"}]),
        _usage("lib/b.js", [{"method": "./yaml:parse", "symbol": "parse"}]),
        _usage("lib/c.js", [{"method": "yaml.js::program:parse", "symbol": "parse"}]),
    ]
    assert _join(records) == []


def test_an_import_specifier_joins_its_package():
    assert _join([_usage("lib/a.js", [{"method": "glob:Glob", "symbol": "<operator>.new"}])]) == [
        ["pkg:npm/glob@14.0.4"]
    ]
    assert _join([_usage("lib/a.ts", [{"method": "@npmcli/fs:readFile"}])]) == [
        ["pkg:npm/%40npmcli/fs@6.0.0"]
    ]
    assert _join([_usage("bin/a.mjs", [{"method": "yargs/helpers:hideBin"}])]) == [
        ["pkg:npm/yargs@18.2.0"]
    ]
    assert _join([_usage("app.py", [{"method": "yaml.safe_load"}])]) == [["pkg:pypi/pyyaml@6.0.2"]]


def test_a_python_record_never_answers_through_npm_and_the_stdlib_never_joins():
    records = [
        _usage("app.py", [{"method": "glob.glob"}]),
        _usage("app.py", [{"method": "typing.cast"}], line=2),
        _usage("lib/a.js", [{"method": "requests.get"}]),
    ]
    assert _join(records) == []


EVINSE_BOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "components": [
        {
            "purl": "pkg:npm/glob@14.0.4",
            "evidence": {
                "occurrences": [{"location": "lib/files.js", "line": 3}],
                "callstack": {
                    "frames": [
                        {"fullFilename": "lib/parallel.js", "line": 59, "function": "map"},
                        {"fullFilename": "lib/files.js", "line": 3, "function": "find"},
                    ]
                },
            },
        }
    ],
}


def test_the_atom_usage_join_answers_through_occurrences_not_callstack_frames():
    """A callstack frame sits on every application line of a chain that
    reaches the package; an atom usage at such a line is not a use of it."""
    index = evinse.build_evinse_index(copy.deepcopy(EVINSE_BOM))
    assert index is not None
    at_frame = _usage("lib/parallel.js", [{"method": "__ecma.Array:map"}], line=59)
    at_occurrence = _usage("lib/files.js", [{"method": "glob:glob"}], line=3)
    joined, unmatched = attribute_atom_usages_evinse([at_frame, at_occurrence], lambda _r: index)
    assert [(r.locations[0].file, r.subject.purls) for r in joined] == [
        ("lib/files.js", ["pkg:npm/glob@14.0.4"])
    ]
    assert unmatched == 1
    # The language tools' records keep joining through the frames.
    location = EvidenceLocation(file="lib/parallel.js", line=59)
    assert index.purls_at((location,)) == ()
    assert index.purls_at((location,), frames=True) == ("pkg:npm/glob@14.0.4",)


def test_merged_indexes_keep_both_boms_evidence():
    first = evinse.build_evinse_index(copy.deepcopy(EVINSE_BOM))
    assert first is not None
    other = copy.deepcopy(EVINSE_BOM)
    other["components"][0]["purl"] = "pkg:npm/tar@7.5.22"
    second = evinse.build_evinse_index(other)
    assert second is not None
    first.merge(second)
    location = EvidenceLocation(file="lib/files.js", line=3)
    assert first.purls_at((location,)) == ("pkg:npm/glob@14.0.4", "pkg:npm/tar@7.5.22")


def test_a_plain_call_joins_only_where_cdxgen_saw_the_file_use_the_package():
    """``const tar = require("tar"); tar()`` reaches atom as a node whose
    method is the bare binding name. It joins when cdxgen recorded an
    occurrence of tar in the same file, and a local function called ``tar``
    in a file with no such occurrence joins nothing."""
    names = declared_component_names([copy.deepcopy(BOM)])
    call = [{"symbol": "tar"}, {"symbol": "tar", "method": "tar"}]
    used = _usage("lib/docker.js", call)
    local = _usage("lib/table.js", call)

    def file_purls(record):
        return ("pkg:npm/tar@7.5.22",) if record.locations[0].file == "lib/docker.js" else ()

    joined, unmatched = attribute_atom_usages_unique_module(
        [used, local], lambda _r: names, None, file_purls
    )
    assert [(r.locations[0].file, r.subject.purls) for r in joined] == [
        ("lib/docker.js", ["pkg:npm/tar@7.5.22"])
    ]
    assert unmatched == 1
    # Without the file's occurrences, a plain call never joins.
    assert _join([used]) == []


def test_the_index_lists_the_packages_cdxgen_saw_a_file_use():
    index = evinse.build_evinse_index(copy.deepcopy(EVINSE_BOM))
    assert index is not None
    assert index.purls_in_file("lib/files.js") == ("pkg:npm/glob@14.0.4",)
    assert index.purls_in_file("lib/other.js") == ()


# PHP. The slices and the BOM are trimmed cdxgen and atom output for one small
# project (see the README next to them): cdxgen records an occurrence on the
# line of each call, atom anchors a usage record on the method's line and
# gives each call node its own line.

DATA_DIR = Path(__file__).parent / "data" / "atom"
DOMPDF = "pkg:composer/dompdf/dompdf@v3.1.4"
GUZZLE = "pkg:composer/guzzlehttp/guzzle@7.9.2"
PSR7 = "pkg:composer/guzzlehttp/psr7@2.13.8"
CARBON = "pkg:composer/nesbot/carbon@3.8.0"


def _script_slice(file):
    """The usage slice of a script that constructs Dompdf on line 5."""
    call = {
        "name": "pdf",
        "resolvedMethod": "Dompdf\\Dompdf->__construct",
        "lineNumber": 5,
        "label": "CALL",
    }
    return {
        "fileName": file,
        "fullName": f"{file}:<global>",
        "signature": "",
        "lineNumber": 1,
        "usages": [{"targetObj": call, "definedBy": call, "invokedCalls": [], "argToCalls": []}],
    }


SCRIPT_SLICES = {
    "objectSlices": [_script_slice("pdf.php"), _script_slice("tests/bootstrap.php")],
    "userDefinedTypes": [],
}


def _php_index():
    with open(DATA_DIR / "php-bom.cdx.json", encoding="utf-8") as fp:
        return evinse.build_evinse_index(json.load(fp))


def _php_records():
    result = extract(None, usages_files=[str(DATA_DIR / "php-usages.slices.json")])
    return {record.locations[0].method: record for record in result.records}


def _php_join(records):
    """The attributed record of each method, by method name."""
    index = _php_index()
    attributed, _unmatched = attribute_atom_usages_evinse(records, lambda _r: index)
    return {record.locations[0].method: record for record in attributed}


def _join_detail(record):
    return next(caveat.detail for caveat in record.caveats if caveat.kind == "attributed")


def test_php_calls_in_a_method_body_credit_their_package():
    joined = _php_join(_php_records().values())
    purls = {method: set(record.subject.purls) for method, record in joined.items()}
    assert purls == {
        "Lab\\LocalNew->render": {DOMPDF},
        "Lab\\TypedParam->render": {DOMPDF},
        "Lab\\MakesPdf->fromTrait": {DOMPDF},
        "Lab\\Edges->chained": {DOMPDF, GUZZLE},
        "Lab\\Edges->heredoc": {DOMPDF},
        "Lab\\Edges->statics": {CARBON},
        "Lab\\Edges->closures-><lambda>0": {CARBON},
        "Lab\\Edges->arrows-><lambda>1": {GUZZLE, PSR7},
    }
    # Methods with no call on a line the package is used on, a method that
    # only encloses a closure, and a declared package nobody calls.
    assert "Lab\\Edges->closures" not in joined
    assert "Lab\\Edges->localOnly" not in joined
    assert "Lab\\Edges->traits" not in joined
    assert "Lab\\Other->noLibrary" not in joined
    assert not any("monolog" in purl or "psr/log" in purl for p in purls.values() for purl in p)


def test_php_join_states_the_lines_it_joined_at_and_keeps_the_location():
    joined = _php_join(_php_records().values())
    body = joined["Lab\\LocalNew->render"]
    assert [location.line for location in body.locations] == [9]
    assert "the lines of calls the method makes (11, 12, 13, 14)" in _join_detail(body)
    assert "line of the method" not in _join_detail(body)
    signature = joined["Lab\\TypedParam->render"]
    assert "the line of the method the usage sits in" in _join_detail(signature)
    assert "calls the method makes (11, 12, 13)" in _join_detail(signature)


def test_php_call_lines_of_another_file_credit_nothing():
    record = copy.deepcopy(_php_records()["Lab\\LocalNew->render"])
    record.locations[0].file = "src/Copy.php"
    assert _php_join([record]) == {}


def test_php_parameter_and_local_nodes_do_not_join_by_their_line():
    nodes = [{"symbol": "html", "line": 11}, {"symbol": "pdf", "line": 12}]
    assert _php_join([_usage("src/LocalNew.php", nodes, line=9)]) == {}


def test_call_lines_join_only_for_php_records():
    index = evinse.build_evinse_index(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "purl": "pkg:pypi/requests@2.31.0",
                    "evidence": {"occurrences": [{"location": "app.py", "line": 7}]},
                }
            ],
        }
    )
    record = _usage("app.py", [{"symbol": "get", "line": 7, "method": "requests.get"}], line=5)
    attributed, unmatched = attribute_atom_usages_evinse([record], lambda _r: index)
    assert (attributed, unmatched) == ([], 1)


# PHP file-level code. atom writes it as a usage record whose method is the
# file's ``<global>`` method, and cdxgen records an occurrence on the line of
# each call.


def _dompdf_index(*occurrences):
    return evinse.build_evinse_index(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "purl": DOMPDF,
                    "evidence": {
                        "occurrences": [
                            {"location": file, "line": line} for file, line in occurrences
                        ]
                    },
                }
            ],
        }
    )


def _script(file, nodes=None, method=None):
    nodes = nodes or [{"method": "Dompdf\\Dompdf->render", "symbol": "render", "line": 6}]
    record = _usage(file, nodes)
    record.locations[0].method = method or f"{file}:<global>"
    return record


def _joined_files(records, *occurrences):
    index = _dompdf_index(*occurrences)
    joined, unmatched = attribute_atom_usages_evinse(records, lambda _r: index)
    return [record.locations[0].file for record in joined], unmatched


@pytest.mark.parametrize(
    "file",
    [
        "pdf.php",
        "lib/pdf.inc",
        "views/pdf.phtml",
        "pdf.PHP8",
        "modules/pdf/pdf.module",
        "templates/pdf.ctp",
        "bin/pdf",
        "v2.0/bin/pdf",
        "admin/test_smtp.php",
        "install/cli_test.php",
        "admin/Test_Mail.PHP",
        "modules/test_mail.module",
        "SpeedTest.php",
    ],
)
def test_php_file_level_calls_join_in_every_php_file(file):
    assert _joined_files([_script(file)], (file, 6)) == ([file], 0)


def test_call_lines_stay_out_of_a_file_that_is_not_php():
    assert _joined_files([_script("src/pdf.txt")], ("src/pdf.txt", 6)) == ([], 1)


def test_a_php_import_without_a_call_is_not_joined():
    """The import gives a node no method, and no occurrence sits on the line
    of a call, since the script makes none."""
    record = _script("pdf.php", nodes=[{"symbol": "Dompdf", "line": 3}])
    assert _joined_files([record], ("pdf.php", 3)) == ([], 1)


@pytest.mark.parametrize(
    "file",
    [
        "tests/bootstrap.php",
        "Tests/object-manager.php",
        "examples/pdf.inc",
        "test/bin/console",
        "plugins/mysql.test.php",
        "Admin/TESTS/SmtpTest.php",
        "unittests/php/test_config.php",
    ],
)
def test_php_file_level_code_of_tests_and_examples_is_no_reach(file):
    """Neither joined nor counted as unmatched, by any of the three joins."""
    record = _script(file)
    assert _joined_files([record], (file, 6)) == ([], 0)
    names = {"npm:unused": {"pkg:npm/unused@1"}}
    assert attribute_atom_usages_unique_module([record], lambda _r: names) == ([], 0)
    occurrence = _usage(file, [])
    occurrence.producer = EvidenceProducer(name="cdxgen", version="13", report_schema_version="1")
    occurrence.kind = "occurrence"
    occurrence.subject = EvidenceSubject(purls=[DOMPDF])
    named = _script(file, nodes=[{"method": "dompdf.render"}])
    assert attribute_atom_usages([occurrence, named]) == []


@pytest.mark.parametrize("method", ["Lab\\PdfTest->render", "pdf", "pdf-><lambda>0"])
def test_php_functions_in_test_files_join_as_before(method):
    record = _script("tests/PdfTest.php", method=method)
    assert _joined_files([record], ("tests/PdfTest.php", 6)) == (["tests/PdfTest.php"], 0)


def test_a_php_file_level_usage_slice_joins_through_the_adapter(tmp_path):
    slices = tmp_path / "usages.slices.json"
    slices.write_text(json.dumps(SCRIPT_SLICES), encoding="utf-8")
    result = extract(None, usages_files=[str(slices)])
    index = _dompdf_index(("pdf.php", 5), ("tests/bootstrap.php", 5))
    joined, unmatched = attribute_atom_usages_evinse(result.records, lambda _r: index)
    assert [(r.locations[0].method, r.subject.purls) for r in joined] == [
        ("pdf.php:<global>", [DOMPDF])
    ]
    assert unmatched == 0


def _hinted(sites, symbols, call_line=8):
    """The join of a method on line 3 that makes one unrelated call on
    ``call_line``. ``sites`` are the callsites ``(line, kind, resolvedMethod)``
    atom wrote and ``symbols`` the occurrences ``(line, symbol)`` of Dompdf."""
    from analysis_lib.evidence.adapters.cdxgen import extract as cdxgen_extract

    call = {"name": "x", "resolvedMethod": "strlen", "lineNumber": call_line, "label": "CALL"}
    usages = {
        "fileName": "src/A.php",
        "fullName": "Lab\\A->show",
        "signature": "",
        "lineNumber": 3,
        "usages": [{"targetObj": call, "definedBy": call, "invokedCalls": [], "argToCalls": []}],
    }
    callsites = [
        {
            "file": "src/A.php",
            "line": line,
            "col": col,
            "method": "Lab\\A->show",
            "kind": kind,
            "resolvedMethod": resolved,
        }
        for col, (line, kind, resolved) in enumerate(sites)
    ]
    occurrences = [
        {"location": "src/A.php", "line": line, "symbol": symbol} for line, symbol in symbols
    ]
    component = {"type": "library", "name": "dompdf", "bom-ref": DOMPDF, "purl": DOMPDF}
    bom = {"components": [{**component, "evidence": {"occurrences": occurrences}}]}
    index = evinse.build_evinse_index(copy.deepcopy(bom))
    records = [*cdxgen_extract(bom, source="b").records]
    with tempfile.TemporaryDirectory() as folder:
        paths = []
        for name, content in (
            ("usages.slices.json", {"objectSlices": [usages], "userDefinedTypes": []}),
            ("callsites.slices.json", {"callsites": callsites}),
        ):
            paths.append(Path(folder) / name)
            paths[-1].write_text(json.dumps(content), encoding="utf-8")
        records += extract(None, usages_files=[paths[0]], callsites_files=[paths[1]]).records
    missed = []
    joined, unmatched = attribute_atom_usages_evinse(records, lambda _r: index, None, missed)
    assert unmatched == len(missed) == 0
    return [record.subject.purls for record in joined]


CLASS = "Dompdf\\Dompdf"


@pytest.mark.parametrize(
    "sites, symbols, reached",
    [
        ([(3, "decltype", CLASS)], [(3, CLASS)], False),
        # The hint shares its line with an unrelated call.
        ([(8, "decltype", CLASS)], [(8, CLASS)], False),
        ([(3, "decltype", CLASS.upper())], [(3, CLASS)], False),
        ([(3, "decltype", CLASS), (8, "call", f"{CLASS}->render")], [(3, CLASS)], False),
        # The hinted object is called, on another line or on the same one.
        (
            [(3, "decltype", CLASS), (8, "call", f"{CLASS}->render")],
            [(3, CLASS), (8, f"{CLASS}.render")],
            True,
        ),
        (
            [(3, "decltype", CLASS), (3, "call", f"{CLASS}->render")],
            [(3, CLASS), (3, f"{CLASS}.render")],
            True,
        ),
        ([(3, "decltype", CLASS), (3, "new", f"{CLASS}->__construct")], [(3, CLASS)], True),
        ([(8, "new", f"{CLASS}->__construct")], [(8, CLASS)], True),
        # Without a callsite record the kind of the use is not known.
        ([], [(3, CLASS)], True),
    ],
)
def test_a_php_type_hint_alone_is_no_reach(sites, symbols, reached):
    assert _hinted(sites, symbols) == ([[DOMPDF]] if reached else [])
