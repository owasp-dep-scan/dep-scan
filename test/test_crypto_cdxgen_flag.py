"""``--include-crypto`` reaches cdxgen only when the scan runs the crypto
check, through every way dep-scan starts cdxgen: the local command, the
container image and the server request."""

import json

import pytest
from xbom_lib import cdxgen as cdxgen_mod


def _options(tmp_path, **extra):
    return {
        "project_type": ["python"],
        "slices_dir": str(tmp_path / "slices"),
        "project_token": None,
        **extra,
    }


@pytest.fixture
def local_runs(monkeypatch):
    runs = []

    def fake_exec_tool(args, *a, **k):
        runs.append(list(args))
        bom = args[args.index("-o") + 1]
        with open(bom, "w", encoding="utf-8") as handle:
            json.dump({"bomFormat": "CycloneDX", "components": []}, handle)
        return cdxgen_mod.BOMResult(success=True, command_output="BOM saved")

    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "exec_tool", fake_exec_tool)
    return runs


@pytest.mark.parametrize("crypto", [False, True])
def test_the_local_cdxgen_gets_include_crypto_only_with_the_crypto_check(
    tmp_path, local_runs, crypto
):
    src = tmp_path / "src"
    src.mkdir()
    bom = tmp_path / "bom.json"
    options = _options(tmp_path, include_crypto=crypto)
    result = cdxgen_mod.CdxgenGenerator(str(src), str(bom), options=options).generate()
    assert result.success
    assert len(local_runs) == 1, "the fake cdxgen never ran"
    assert ("--include-crypto" in local_runs[0]) is crypto


@pytest.mark.parametrize("crypto", [False, True])
def test_the_cdxgen_image_gets_include_crypto_only_with_the_crypto_check(tmp_path, crypto):
    src = tmp_path / "src"
    src.mkdir()
    bom = tmp_path / "bom.json"
    generator = cdxgen_mod.CdxgenImageBasedGenerator(
        str(src), str(bom), options=_options(tmp_path, include_crypto=crypto)
    )
    _image, command = generator._container_run_cmd()
    assert "-o" in command, "the command is the container run of cdxgen"
    assert ("--include-crypto" in command) is crypto


@pytest.mark.parametrize("crypto", [False, True])
def test_the_cdxgen_server_request_names_include_crypto_in_its_own_spelling(
    tmp_path, monkeypatch, crypto
):
    posted = {}

    class FakeResponse:
        status_code = 200

        def json(self):
            return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def post(self, url, json=None, headers=None):
            posted.update(json or {})
            return FakeResponse()

    monkeypatch.setattr(cdxgen_mod.httpx, "Client", FakeClient)
    options = {
        "cdxgen_server": "http://127.0.0.1:9090",
        "project_type": ["js"],
        "include_crypto": crypto,
    }
    result = cdxgen_mod.CdxgenServerGenerator(
        str(tmp_path), str(tmp_path / "bom.json"), options=options
    ).generate()
    assert result.success
    assert posted["includeCrypto"] is crypto
    assert "include_crypto" not in posted
