"""``--bom-engine auto`` runs a local cdxgen before the cdxgen container image.

No real docker or cdxgen runs: the generators are fakes, and the lookup that
finds a local cdxgen is monkeypatched. The version a local cdxgen reports
never changes the choice.
"""

import subprocess

import pytest

from depscan.lib import bom as bom_mod
from xbom_lib import BOMResult


class _FakeGenerator:
    """Records that it was chosen and writes the requested BOM."""

    name = "fake"
    chosen = []

    def __init__(self, src_dir, bom_file, logger=None, options=None):
        self.bom_file = bom_file

    def generate(self):
        type(self).chosen.append(type(self).name)
        with open(self.bom_file, "w", encoding="utf-8") as fp:
            fp.write("{}")
        return BOMResult(success=True, returncode=0)


class _LocalGenerator(_FakeGenerator):
    name = "local"


class _ImageGenerator(_FakeGenerator):
    name = "image"


@pytest.fixture()
def engines(monkeypatch):
    """Fake generators, a docker that is on PATH, and no CDXGEN_CMD."""
    _FakeGenerator.chosen = []
    monkeypatch.setattr(bom_mod, "CdxgenGenerator", _LocalGenerator)
    monkeypatch.setattr(bom_mod, "CdxgenImageBasedGenerator", _ImageGenerator)
    monkeypatch.setattr(bom_mod.shutil, "which", lambda cmd: "/usr/bin/docker")
    monkeypatch.setattr(bom_mod.sys, "platform", "linux")
    monkeypatch.delenv("CDXGEN_CMD", raising=False)
    monkeypatch.setattr(bom_mod, "_has_bundled_cdxgen", lambda: False)
    monkeypatch.setattr(bom_mod, "_local_cdxgen_found", lambda logger=None: True)
    return _FakeGenerator


def _local_cdxgen(monkeypatch, command="/usr/local/bin/cdxgen", version="13.8.0"):
    """A local cdxgen at ``command`` (``False`` for none) that would report
    ``version``. The engine choice must never ask for the version, so any
    process started while choosing fails the test."""
    monkeypatch.setattr(bom_mod, "find_cdxgen_cmd", lambda use_bin=True, logger=None: command)

    def unexpected(*args, **kwargs):
        raise AssertionError(f"no process runs to ask cdxgen ({version}) for its version")

    monkeypatch.setattr(subprocess, "run", unexpected)
    monkeypatch.setattr(subprocess, "Popen", unexpected)


def _scan(tmp_path, **options):
    return bom_mod.create_bom(
        str(tmp_path / "sbom.cdx.json"),
        str(tmp_path),
        {"bom_engine": "auto", "project_type": ["java"], **options},
    )


@pytest.mark.parametrize("version", ["13.8.0", "11.2.7", "99.4", "0.1", None])
def test_a_local_cdxgen_of_any_version_is_used_before_the_image(
    engines, monkeypatch, tmp_path, version
):
    _local_cdxgen(monkeypatch, version=version)
    assert _scan(tmp_path).success
    assert engines.chosen == ["local"]


def test_explicit_cdxgen_cmd_wins_without_a_version_probe(engines, monkeypatch, tmp_path):
    monkeypatch.setenv("CDXGEN_CMD", "/opt/cdxgen/bin/cdxgen")
    _local_cdxgen(monkeypatch, command=None)
    assert _scan(tmp_path).success
    assert engines.chosen == ["local"]


def test_image_is_the_fallback_without_a_local_cdxgen(engines, monkeypatch, tmp_path):
    _local_cdxgen(monkeypatch, command=False)
    assert _scan(tmp_path).success
    assert engines.chosen == ["image"]


def test_explicit_image_engine_is_unchanged_by_a_local_cdxgen(engines, monkeypatch, tmp_path):
    _local_cdxgen(monkeypatch)
    assert _scan(tmp_path, bom_engine="CdxgenImageBasedGenerator").success
    assert engines.chosen == ["image"]


def test_explicit_local_engine_is_unchanged(engines, monkeypatch, tmp_path):
    _local_cdxgen(monkeypatch, command=False)
    assert _scan(tmp_path, bom_engine="CdxgenGenerator").success
    assert engines.chosen == ["local"]


def test_no_docker_and_no_local_cdxgen_still_picks_the_local_generator(
    engines, monkeypatch, tmp_path
):
    _local_cdxgen(monkeypatch, command=False)
    monkeypatch.setattr(bom_mod.shutil, "which", lambda cmd: None)
    assert _scan(tmp_path).success
    assert engines.chosen == ["local"]


def test_local_cdxgen_preferred_decision(monkeypatch):
    monkeypatch.delenv("CDXGEN_CMD", raising=False)
    _local_cdxgen(monkeypatch, version="1.0.0")
    assert bom_mod._local_cdxgen_preferred() is True
    _local_cdxgen(monkeypatch, command=False)
    assert bom_mod._local_cdxgen_preferred() is False
    monkeypatch.setenv("CDXGEN_CMD", "  ")
    assert bom_mod._local_cdxgen_preferred() is False
    monkeypatch.setenv("CDXGEN_CMD", "cdxgen-next")
    assert bom_mod._local_cdxgen_preferred() is True


def test_a_missing_local_cdxgen_fails_with_the_install_command(monkeypatch, tmp_path):
    """With no cdxgen to run, the BOM step fails with the install command
    rather than starting a command that does not exist."""
    monkeypatch.delenv("CDXGEN_CMD", raising=False)
    monkeypatch.setattr(bom_mod, "_has_bundled_cdxgen", lambda: False)
    _local_cdxgen(monkeypatch, command=False)
    result = _scan(tmp_path, bom_engine="CdxgenGenerator")
    assert not result.success
    assert "npm install -g @cdxgen/cdxgen" in (result.failure_reason or "")
    monkeypatch.setenv("CDXGEN_CMD", "/opt/cdxgen/bin/cdxgen")
    assert bom_mod._local_cdxgen_found() is True
