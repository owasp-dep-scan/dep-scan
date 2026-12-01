"""Tests for the joins that give atom's usage records their packages.

atom's usage records name no purl. The module join credits a record to a
package only through an import specifier the record resolves, matched
against the specifiers the project's own BOM answers for; the evinse join
credits it only through an occurrence cdxgen recorded at the record's own
location. Each negative test below pins one way a record used to be
credited to a package its file never imports.
"""

import copy

from analysis_lib.evidence import (
    EVIDENCE_SCHEMA_VERSION,
    Evidence,
    EvidenceLocation,
    EvidencePathNode,
    EvidenceProducer,
    EvidenceSubject,
)
from analysis_lib.evidence.adapters import evinse
from analysis_lib.reachability import (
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
