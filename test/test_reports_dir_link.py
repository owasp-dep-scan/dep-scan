"""A reports directory named through a symbolic link.

The slices and BOM files are listed by their real paths, while the directory
keeps the spelling the user gave. Both name the same files, so every record
source and layout place must come out as it does without the link.
"""

import json
import os
from types import SimpleNamespace

import pytest

from analysis_lib.reachability import report_source
from depscan.lib import crypto_inventory, pipeline, scan_directory


@pytest.fixture
def linked_reports(tmp_path):
    real = tmp_path / "real"
    slices = real / "reports" / "slices" / "php" / "app" / "reachables.slices.json"
    slices.parent.mkdir(parents=True)
    slices.write_text(
        json.dumps(
            [
                {
                    "flows": [{"parentFileName": "a.php", "lineNumber": 1}],
                    "purls": ["pkg:composer/acme/mail@1.0.0"],
                }
            ]
        )
    )
    link = tmp_path / "link"
    try:
        link.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("symbolic links are not available")
    return str(link / "reports"), os.path.realpath(slices)


def test_a_file_named_by_its_real_path_keeps_its_place_below_a_linked_directory(
    linked_reports,
):
    reports, slices = linked_reports
    relative = "slices/php/app/reachables.slices.json"
    assert report_source(slices, reports) == relative
    assert scan_directory.recorded_path(slices, reports) == relative
    assert scan_directory.layout_place(slices, reports) == ("slices", None, "php", "app")
    assert pipeline._relative_path(slices, reports) == relative
    assert (
        crypto_inventory._scan_relative(SimpleNamespace(reports_dir=reports), slices) == relative
    )


@pytest.mark.skipif(os.sep == "\\", reason="a backslash separates folders on Windows")
def test_a_backslash_in_a_posix_file_name_stays_in_the_recorded_path(tmp_path):
    name = "a\\..\\..\\b.toml"

    assert scan_directory.recorded_path(str(tmp_path / name), str(tmp_path)) == name


def test_atom_records_keep_their_project_below_a_linked_reports_directory(
    linked_reports, tmp_path
):
    reports, slices = linked_reports
    ctx = SimpleNamespace(
        args=SimpleNamespace(),
        atom_results={},
        doctor_report=None,
        source_root=str(tmp_path),
        reports_dir=reports,
        depscan_options={},
    )
    scan = pipeline.TypeScan(project_type="php")
    options = SimpleNamespace(
        bom_dir=reports, bom_files=[], slices_files=[slices], openapi_spec_files=[]
    )
    result = pipeline._atom_adapter_result(ctx, scan, options)
    assert result.status == "completed"
    assert [record.source for record in result.records] == [
        "slices/php/app/reachables.slices.json"
    ]


def test_the_recorded_source_root_resolves_from_the_link_and_from_its_target(tmp_path):
    """A link higher up, as macOS's /tmp is: the manifest's relative
    ``sourceRoot`` must lead to the tree from either spelling of the scan
    directory."""
    top = tmp_path / "private" / "tmp"
    (top / "reports" / "scan").mkdir(parents=True)
    (top / "src").mkdir()
    link = tmp_path / "tmp"
    try:
        link.symlink_to(top, target_is_directory=True)
    except OSError:
        pytest.skip("symbolic links are not available")
    linked = str(link / "reports" / "scan")
    recorded = scan_directory.source_root_entry({"src_dir": str(top / "src")}, linked)
    assert recorded
    for spelling in (linked, str(top / "reports" / "scan")):
        resolved = os.path.normpath(os.path.join(spelling, recorded))
        assert os.path.realpath(resolved) == os.path.realpath(top / "src")
