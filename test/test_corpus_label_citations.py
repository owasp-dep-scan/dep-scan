"""Every file and line a corpus label cites exists in the fixture it labels.

A label states why a finding is expected or forbidden by pointing at the
fixture's own source (``unpinned.yml:13``, ``build.sh:10``). A citation that
names a missing file or a line past the end of its file reads as evidence
and proves nothing, so this test resolves each one against the committed
fixture. Only fixture items are checked: the items that clone a repository
have no committed tree to read.
"""

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
CORPUS = REPO / "contrib" / "corpus"

#: ``file:line`` and ``file:first-last`` citations. The file part is a path
#: or a bare name with an extension (``.mcp.json``, ``Program.cs``) or no
#: extension (``Modelfile``). A host and port after a slash (the
#: ``localhost:3000`` of a URL) is not one, and a name with no extension
#: that is not a file of the fixture is passed over.
_CITATION = re.compile(r"(?<![\w/.-])([A-Za-z0-9_.][\w./-]*):(\d+)(?:-(\d+))?(?!\w)")

#: A bare ``:line`` after a cited file in the same sentence cites that file
#: again (``unpinned.yml:13 uses ... and :15 uses``).
_CONTINUATION = re.compile(r"(?<![\w/.-]):(\d+)(?!\w)")


def _fixture_items():
    manifest = json.loads((CORPUS / "depscan.corpus.json").read_text(encoding="utf-8"))
    for item in manifest["items"]:
        if item.get("kind") != "fixture" or not item.get("labels"):
            continue
        yield item["name"], REPO / item["storage"]["location"], CORPUS / item["labels"]


def _strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)


def _resolve(root: Path, name: str):
    """The fixture files a cited name can mean: the path from the fixture
    root, else every file with that base name."""
    direct = root / name
    if direct.is_file():
        return [direct]
    return [
        path
        for path in root.rglob(Path(name).name)
        if path.is_file() and path.as_posix().endswith("/" + name.lstrip("/"))
    ]


def _line_count(path: Path) -> int:
    return len(path.read_bytes().decode("utf-8", errors="replace").splitlines())


def _citations(text: str):
    """The ``(name, first line, last line, offset)`` of every citation."""
    found = [
        (m.group(1), int(m.group(2)), int(m.group(3) or m.group(2)), m.start())
        for m in _CITATION.finditer(text)
    ]
    last_name = None
    ordered = []
    marks = {start: (name, first, last) for name, first, last, start in found}
    for match in sorted(
        [*_CITATION.finditer(text), *_CONTINUATION.finditer(text)], key=lambda m: m.start()
    ):
        if match.start() in marks:
            last_name = marks[match.start()][0]
            ordered.append((*marks[match.start()],))
        elif last_name is not None:
            ordered.append((last_name, int(match.group(1)), int(match.group(1))))
    return ordered


def _problems():
    problems, checked = [], 0
    for item, root, labels in _fixture_items():
        for text in _strings(json.loads(labels.read_text(encoding="utf-8"))):
            for name, first, last in _citations(text):
                candidates = _resolve(root, name)
                if not candidates:
                    if "." in Path(name).name.lstrip("."):
                        problems.append(f"{item}: {name}:{first} names no file of the fixture")
                    continue
                checked += 1
                if not any(first >= 1 and last <= _line_count(path) for path in candidates):
                    sizes = ", ".join(str(_line_count(path)) for path in candidates)
                    problems.append(
                        f"{item}: {name}:{first}"
                        + (f"-{last}" if last != first else "")
                        + f" is past the end of the file ({sizes} lines)"
                    )
    return problems, checked


def test_every_cited_file_and_line_exists():
    problems, checked = _problems()
    # Positive control: the walk read citations at all.
    assert checked > 50, "the fixture labels hold well over fifty file:line citations"
    assert not problems, "\n".join(problems)


@pytest.mark.parametrize(
    "text, expected",
    [
        (
            "unpinned.yml:6 grants, :13 uses and :15 uses",
            [("unpinned.yml", 6, 6), ("unpinned.yml", 13, 13), ("unpinned.yml", 15, 15)],
        ),
        ("handler (Program.cs:8-12) serialises", [("Program.cs", 8, 12)]),
        ("at http://localhost:3000/mcp only", []),
        ("Modelfile:1 reads FROM llama", [("Modelfile", 1, 1)]),
    ],
)
def test_the_citation_reader_finds_the_shapes_the_labels_use(text, expected):
    assert _citations(text) == expected


def test_a_citation_past_the_end_of_its_file_is_reported(tmp_path, monkeypatch):
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    (fixture / "ten.yml").write_text("a\n" * 10, encoding="utf-8")
    labels = tmp_path / "labels.json"
    labels.write_text(
        json.dumps({"findings": {"expected": [{"citation": "ten.yml:10 fine, ten.yml:13 not"}]}}),
        encoding="utf-8",
    )
    monkeypatch.setitem(globals(), "_fixture_items", lambda: [("negative", fixture, labels)])
    problems, checked = _problems()
    assert checked == 2
    assert problems == ["negative: ten.yml:13 is past the end of the file (10 lines)"]
