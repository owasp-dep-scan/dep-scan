"""The restore output outside the scanned folder that dep-scan names to dosai."""

import json
import logging
import os
import sys
from types import SimpleNamespace

import pytest

from depscan.lib import bom as bom_lib
from depscan.lib import crypto_inventory, dotnet_restore
from depscan.lib.bom import run_dosai_reachability
from depscan.lib.dotnet_restore import UNSUPPORTED, restore_gaps, restore_outputs
from depscan.lib.projects import ProjectRoot
from xbom_lib import dosai as dosai_mod

ASSETS = "project.assets.json"

FAKE_DOSAI = """#!{python}
import json, sys
args = sys.argv[1:]
with open({log!r}, "a") as log:
    log.write(json.dumps(args) + "\\n")
if "--version" in args:
    print("5.2.0")
elif "--help" in args:
    print("  --path <path> (REQUIRED)  The folder\\n{help}")
elif "--restore-output" in args and not {supported}:
    sys.exit("Unrecognized command or argument '--restore-output'.")
else:
    report = {{"Metadata": {{"Tool": "Dosai"}}, "PackageReachability": []}}
    with open(args[args.index("--o") + 1], "w") as out:
        json.dump(report, out)
"""


@pytest.fixture
def fake_dosai(tmp_path, monkeypatch):
    """Install a dosai that records its arguments. The ``-full`` in its name
    says that it needs no .NET runtime."""
    if os.name == "nt":
        pytest.skip("the fake dosai is a script with a shebang line")

    def install(supported=True):
        binary = tmp_path / f"dosai-full-{supported}"
        log = tmp_path / "calls.jsonl"
        option = "  --restore-output <restore-output>  A file" if supported else ""
        binary.write_text(
            FAKE_DOSAI.format(
                python=sys.executable, log=str(log), help=option, supported=supported
            )
        )
        binary.chmod(0o755)
        monkeypatch.setenv("DOSAI_CMD", str(binary))

        def calls():
            """The recorded runs without the version probes."""
            lines = log.read_text().splitlines() if log.exists() else []
            return [args for args in map(json.loads, lines) if args != ["--version"]]

        return calls

    return install


def _project(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("<Project />")
    return path


def _assets(path, project):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"project": {"restore": {"projectPath": str(project)}}}))
    return path


def _bom(*sources, purl="pkg:nuget/YamlDotNet@18.1.1"):
    """A BOM with one package read from ``sources``, as cdxgen writes it."""
    return {
        "bomFormat": "CycloneDX",
        "components": [
            {
                "purl": purl,
                "properties": [{"name": "internal:SrcFile", "value": str(s)} for s in sources],
            }
        ],
    }


@pytest.fixture
def app(tmp_path):
    """A project folder whose restore output lies beside it."""
    project = _project(tmp_path / "repo" / "App" / "App.csproj")
    assets = _assets(tmp_path / "repo" / "artifacts" / "obj" / "App" / ASSETS, project)
    return SimpleNamespace(
        root=project.parent, project=project, assets=assets, named=f"../artifacts/obj/App/{ASSETS}"
    )


def _scan(tmp_path, root, document, **options):
    reports = tmp_path / "reports"
    reports.mkdir(exist_ok=True)
    bom_file = reports / "sbom-dotnet.cdx.json"
    bom_file.write_text(json.dumps(document))
    result = run_dosai_reachability(
        str(bom_file),
        str(root),
        options={
            "project_type": ["dotnet"],
            "reachability_analyzer": "FrameworkReachability",
            "reports_dir": str(reports),
            **options,
        },
    )
    assert result is not None
    return result


def _named(args):
    return [args[i + 1] for i, arg in enumerate(args) if arg == "--restore-output"]


def _gaps(result):
    return [caveat.detail for caveat in result.caveats if caveat.kind == "coverage-gap"]


@pytest.mark.parametrize("absolute", [False, True])
def test_both_dosai_runs_get_the_file_the_bom_names(tmp_path, app, fake_dosai, absolute):
    calls = fake_dosai()
    source = app.assets if absolute else app.named
    result = _scan(tmp_path, app.root, _bom(source, "App.csproj"))
    assert result.status == "completed"
    assert _gaps(result) == []
    runs = [args for args in calls() if "--help" not in args]
    assert [args[0] for args in runs] == ["dataflows", "methods"]
    assert [_named(args) for args in runs] == [[os.path.realpath(app.assets)]] * 2


def test_restore_output_in_the_scanned_folder_is_left_to_dosai(tmp_path, app, fake_dosai):
    calls = fake_dosai()
    _assets(app.root / "obj" / ASSETS, app.project)
    result = _scan(tmp_path, app.root, _bom(f"obj/{ASSETS}", "App.csproj"))
    assert _gaps(result) == []
    # dosai is not asked for an option that is not needed.
    assert [args[0] for args in calls()] == ["dataflows", "methods"]
    assert not any("--restore-output" in args or "--help" in args for args in calls())


def test_an_older_dosai_runs_without_the_option_and_the_scan_says_so(
    tmp_path, app, fake_dosai, caplog
):
    calls = fake_dosai(supported=False)
    with caplog.at_level(logging.WARNING):
        result = _scan(tmp_path, app.root, _bom(app.named, "App.csproj"))
    assert result.status == "completed"
    assert _gaps(result) == [UNSUPPORTED]
    assert caplog.text.count("does not support --restore-output") == 1
    assert [args[0] for args in calls() if "--help" not in args] == ["dataflows", "methods"]
    assert sum("--help" in args for args in calls()) == 1


def test_a_report_of_cdxgen_starts_no_dosai(tmp_path, app, fake_dosai):
    calls = fake_dosai()
    slices = tmp_path / "slices"
    slices.mkdir()
    (slices / "semantics.slices.json").write_text(
        json.dumps({"Metadata": {"Tool": "Dosai"}, "methods": {}, "dataflows": {}})
    )
    result = _scan(tmp_path, app.root, _bom("App.csproj"), slices_dir=str(slices))
    assert result.status == "completed"
    assert _gaps(result) == []
    assert calls() == []


@pytest.mark.parametrize("supported", [True, False])
def test_the_crypto_run_gets_the_file(tmp_path, app, fake_dosai, supported):
    calls = fake_dosai(supported)
    bom_file = tmp_path / "sbom.cdx.json"
    bom_file.write_text(json.dumps(_bom(app.named, "App.csproj")))
    ctx = SimpleNamespace(reports_dir=str(tmp_path / "reports"), depscan_options={})
    scan = SimpleNamespace(project_type="dotnet", bom_files=[str(bom_file)], bom_dir=None)
    _result, run, caveats = crypto_inventory.dosai_crypto_pass(ctx, scan, str(app.root))
    assert run["status"] == "completed"
    (args,) = [args for args in calls() if args[0] == "crypto"]
    assert _named(args) == ([os.path.realpath(app.assets)] if supported else [])
    assert [caveat["detail"] for caveat in caveats] == ([] if supported else [UNSUPPORTED])


def test_a_file_that_is_not_the_projects_own_is_refused(tmp_path, app):
    outside = tmp_path / "other"
    foreign = _assets(outside / "a" / ASSETS, _project(outside / "Other.csproj"))
    gone = _assets(outside / "b" / ASSETS, app.root / "Gone.csproj")
    no_project = _assets(outside / "c" / ASSETS, app.root / "notes.txt")
    (app.root / "notes.txt").write_text("")
    relative = _assets(outside / "d" / ASSETS, "App.csproj")
    broken = outside / "e" / ASSETS
    broken.parent.mkdir()
    broken.write_text("[" * 200_000)
    directory = outside / "f" / ASSETS
    directory.mkdir(parents=True)
    renamed = _assets(outside / "g" / "secrets.json", app.project)
    sources = [foreign, gone, no_project, relative, broken, directory, renamed]
    sources += [outside / "missing" / ASSETS, f"//host/share/{ASSETS}", f"\\\\host\\s\\{ASSETS}"]
    outputs = restore_outputs([(_bom(*sources), str(app.root))], str(app.root))
    assert outputs.files == []
    assert outputs.refused == {
        "a named file records no project of the scanned folder": 5,
        "a named path is not an existing regular file": 2,
    }
    gaps = restore_gaps(outputs, str(app.root))
    assert len(gaps) == 2
    assert all(gap.startswith("used packages may show as unknown") for gap in gaps)


def test_links_are_followed_before_a_file_is_judged(tmp_path, app):
    other = _assets(tmp_path / "secret.json", app.project)
    link = tmp_path / "linked" / ASSETS
    link.parent.mkdir()
    try:
        link.symlink_to(other)
        (tmp_path / "scan").symlink_to(app.root, target_is_directory=True)
        (app.root / "obj").symlink_to(app.assets.parent, target_is_directory=True)
    except OSError:
        pytest.skip("this account cannot create links")
    # A link named project.assets.json does not make another file one.
    outputs = restore_outputs([(_bom(link), str(app.root))], str(app.root))
    assert outputs.files == []
    assert list(outputs.refused) == ["a named path is a link to a file with another name"]
    # The scanned folder is reached through a link, and so is the file.
    scan = str(tmp_path / "scan")
    outputs = restore_outputs([(_bom(f"obj/{ASSETS}"), scan)], scan)
    assert outputs.files == [os.path.realpath(app.assets)]


def test_several_projects_are_sorted_and_limited(tmp_path, monkeypatch):
    root = tmp_path / "src"
    for name in "CAB":
        project = _project(root / name / f"{name}.csproj")
        _assets(tmp_path / "out" / name / ASSETS, project)
    documents = [(_bom(*[f"../out/{n}/{ASSETS}" for n in "CAB"]), str(root))]
    # The BOM of one project starts its paths in the project folder.
    documents.append((_bom(f"../../out/A/{ASSETS}"), str(root / "A")))
    expected = [os.path.realpath(tmp_path / "out" / n / ASSETS) for n in "ABC"]
    assert restore_outputs(documents, str(root)).files == expected
    args = dosai_mod._build_dosai_args("s", "o", "methods", restore_outputs=expected)
    assert _named(args) == expected
    monkeypatch.setattr(dotnet_restore, "MAX_RESTORE_OUTPUTS", 2)
    outputs = restore_outputs(documents, str(root))
    assert outputs.files == expected[:2]
    assert outputs.refused == {"it is given no more than 2": 1}


def test_windows_paths_compare_without_case(app, monkeypatch):
    root = os.path.realpath(app.root)
    monkeypatch.setattr(os.path, "normcase", lambda path: path.lower())
    assert dotnet_restore._inside(os.path.join(root.upper(), "app.CSPROJ"), root)
    assert not dotnet_restore._inside(root.upper() + "2", root)


def test_a_path_below_the_temporary_directory_is_found(tmp_path, app, monkeypatch):
    # cdxgen writes such a path as its part below that directory.
    monkeypatch.setenv("CDXGEN_TEMP_DIR", str(tmp_path))
    named = os.path.relpath(app.assets, tmp_path)
    outputs = restore_outputs([(_bom(named), str(app.root))], str(app.root))
    assert outputs.files == [os.path.realpath(app.assets)]


def test_a_confined_server_reads_only_its_paths(tmp_path, app):
    documents = [(_bom(app.named), str(app.root))]
    allowed = restore_outputs(documents, str(app.root), [str(tmp_path / "repo")])
    assert allowed.files == [os.path.realpath(app.assets)]
    refused = restore_outputs(documents, str(app.root), [str(app.root)])
    assert refused.files == []
    assert list(refused.refused) == ["a named path lies outside what the server may read"]


def test_a_project_without_restore_output_is_stated(tmp_path, app, fake_dosai):
    calls = fake_dosai()
    (gap,) = _gaps(_scan(tmp_path, app.root, _bom("App.csproj")))
    assert "no restore output (project.assets.json) is known for App.csproj" in gap
    assert not any("--restore-output" in args for args in calls())


def test_nothing_is_stated_when_the_restore_output_may_be_there(tmp_path, app):
    def gaps(*sources, purl="pkg:nuget/A@1.0.0", extra_args=()):
        outputs = restore_outputs([(_bom(*sources, purl=purl), str(app.root))], str(app.root))
        return restore_gaps(outputs, str(app.root), extra_args=extra_args)

    assert len(gaps("App.csproj")) == 1
    # Another manifest lists the packages, or the scan has no NuGet package.
    assert gaps("App.csproj", "packages.lock.json") == []
    assert gaps("App.csproj", purl="pkg:npm/a@1.0.0") == []
    assert gaps() == []
    # The user lets dosai find the restore output in another way.
    assert gaps("App.csproj", extra_args=["--restore-output=x"]) == []
    # dosai finds a file below the scanned folder that the BOM does not name.
    found = _assets(app.root / "out" / "App" / ASSETS, tmp_path / "Other.csproj")
    assert gaps("App.csproj") == []
    _assets(found, app.project)
    assert gaps("App.csproj") == []
    _assets(found, _project(app.root / "Lib" / "Lib.csproj"))
    assert len(gaps("App.csproj")) == 1


def test_a_scan_of_several_projects_says_it_once(tmp_path, fake_dosai, monkeypatch, caplog):
    fake_dosai(supported=False)
    roots = []
    for name in "AB":
        project = _project(tmp_path / "src" / name / f"{name}.csproj")
        _assets(tmp_path / "out" / name / ASSETS, project)
        roots.append(ProjectRoot(root=str(project.parent), token=name))

    def create_bom(bom_file, src_dir, options=None):
        name = os.path.basename(src_dir)
        with open(bom_file, "w", encoding="utf-8") as handle:
            json.dump(_bom(f"../../out/{name}/{ASSETS}"), handle)
        result = run_dosai_reachability(bom_file, src_dir, options=options)
        assert result is not None
        return bom_lib.BomResult(
            success=True, bom_files=[bom_file], adapter_results={"dosai": result}
        )

    monkeypatch.setattr(bom_lib, "create_bom", create_bom)
    options = {"project_type": ["dotnet"], "reports_dir": str(tmp_path / "reports")}
    with caplog.at_level(logging.WARNING):
        result = bom_lib.create_boms_per_root(
            str(tmp_path / "src"), roots, str(tmp_path / "reports"), options
        )
    assert _gaps(result.adapter_results["dosai"]) == [UNSUPPORTED]
    assert caplog.text.count("does not support --restore-output") == 1
