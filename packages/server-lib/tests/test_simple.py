import io
import json
import os
import tempfile
from pathlib import Path

import pytest
from quart.testing import QuartClient
from server_lib import ServerOptions
from server_lib import simple as simple_module
from server_lib.simple import app, run_server
from werkzeug.datastructures import FileStorage


def _symlink_or_skip(link: Path, target: Path) -> None:
    """Create a symlink, or skip on Windows hosts that do not allow it."""
    try:
        link.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"symlinks are not available here: {exc}")


@pytest.fixture
def client():
    app.config["TESTING"] = True
    app.config["MAX_CONTENT_LENGTH"] = None
    for config_key in (
        "ALLOWED_HOSTS",
        "ALLOWED_PATHS",
        "API_KEY",
        "ALLOW_PRIVATE_URLS",
        "ALLOW_UNAUTHENTICATED_BIND",
        "CDXGEN_SERVER_URL",
        "MAX_BOM_FILE_SIZE",
        "TRUSTED_HOST_NAMES",
        "create_bom",
        "scan_bom",
    ):
        app.config.pop(config_key, None)
    app.config["MAX_CONTENT_LENGTH"] = None
    return app.test_client()


@pytest.fixture
def allowed_dirs():
    with tempfile.TemporaryDirectory() as safe_dir:
        sub_dir = Path(safe_dir) / "sub"
        sub_dir.mkdir()
        yield str(safe_dir), str(sub_dir)


def inject_scanner(monkeypatch=None, vulnerabilities=None, error=None):
    """Inject a BOM scanner into the app config and record its calls.

    The real scanner is injected by depscan (it cannot be imported here);
    the recording doubles as the positive control that a request reached it.
    """
    calls = []

    def scan_bom(bom_file, reports_dir, project_type, *, suggest_mode=False, fuzzy_search=False):
        calls.append(
            {
                "bom_file": bom_file,
                "reports_dir": reports_dir,
                "project_type": project_type,
                "suggest_mode": suggest_mode,
                "fuzzy_search": fuzzy_search,
            }
        )
        if error is not None:
            raise error
        return list(vulnerabilities or [])

    app.config["scan_bom"] = scan_bom
    return calls


@pytest.mark.asyncio
async def test_host_allowlist_blocks_disallowed(client: QuartClient):
    app.config["ALLOWED_HOSTS"] = ["127.0.0.1"]
    response = await client.get(
        "/scan?type=python&path=/tmp",
        headers={"X-Test-Remote-Addr": "192.168.1.10"},
    )
    assert response.status_code == 403
    data = await response.get_json()
    assert "Host not allowed" in data["message"]


@pytest.mark.asyncio
async def test_host_allowlist_allows_localhost(client: QuartClient):
    app.config["ALLOWED_HOSTS"] = ["127.0.0.1"]
    response = await client.get(
        "/scan?type=python&path=/tmp",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code != 403


@pytest.mark.asyncio
async def test_path_allowlist_blocks_disallowed_path(client: QuartClient, allowed_dirs):
    safe_dir, _ = allowed_dirs
    app.config["ALLOWED_PATHS"] = [safe_dir]
    response = await client.get(
        "/scan?type=python&path=/etc/passwd",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 403
    data = await response.get_json()
    assert "Path not allowed" in data["message"]


@pytest.mark.asyncio
async def test_path_allowlist_allows_subdir(client: QuartClient, allowed_dirs):
    safe_dir, sub_dir = allowed_dirs
    app.config["ALLOWED_PATHS"] = [safe_dir]
    response = await client.get(
        f"/scan?type=python&path={sub_dir}",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code != 403


@pytest.mark.asyncio
async def test_path_allowlist_prevents_traversal(client: QuartClient, allowed_dirs):
    safe_dir, _ = allowed_dirs
    app.config["ALLOWED_PATHS"] = [safe_dir]
    malicious_path = os.path.join(safe_dir, "..", "..", "etc", "passwd")
    response = await client.get(
        f"/scan?type=python&path={malicious_path}",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 403
    data = await response.get_json()
    assert "Path not allowed" in data["message"]


@pytest.mark.asyncio
async def test_path_allowlist_blocks_prefix_bypass(client: QuartClient, tmp_path):
    safe_dir = tmp_path / "data"
    safe_dir.mkdir()
    attacker_dir = tmp_path / "database"
    attacker_dir.mkdir()
    app.config["ALLOWED_PATHS"] = [str(safe_dir)]
    response = await client.get(
        f"/scan?type=python&path={attacker_dir}",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 403
    data = await response.get_json()
    assert "Path not allowed" in data["message"]


def test_path_allowlist_skips_invalid_entries(monkeypatch, tmp_path):
    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()
    target_dir = allowed_dir / "subdir"
    target_dir.mkdir()

    real_commonpath = simple_module.os.path.commonpath

    def flaky_commonpath(paths):
        if paths[1] == "/invalid":
            raise ValueError("bad allowlist entry")
        return real_commonpath(paths)

    monkeypatch.setattr(simple_module.os.path, "commonpath", flaky_commonpath)

    assert simple_module._is_allowed_scan_path(str(target_dir), ["/invalid", str(allowed_dir)])


@pytest.mark.asyncio
async def test_path_from_json_body_enforced(client: QuartClient, allowed_dirs):
    safe_dir, _ = allowed_dirs
    app.config["ALLOWED_PATHS"] = [safe_dir]
    response = await client.post(
        "/scan",
        json={"type": "python", "path": "/tmp/evil"},
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 403
    data = await response.get_json()
    assert "Path not allowed" in data["message"]


@pytest.mark.asyncio
async def test_security_headers(client: QuartClient):
    response = await client.get("/")
    headers = response.headers
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "SAMEORIGIN"
    assert headers.get("X-XSS-Protection") == "1; mode=block"
    assert headers.get("Strict-Transport-Security") is None
    response_scan = await client.get("/scan", headers={"X-Test-Remote-Addr": "127.0.0.1"})
    headers_scan = response_scan.headers
    assert headers_scan.get("X-Content-Type-Options") == "nosniff"
    assert headers_scan.get("X-Frame-Options") == "SAMEORIGIN"
    assert headers_scan.get("X-XSS-Protection") == "1; mode=block"
    assert headers_scan.get("Strict-Transport-Security") is None


@pytest.mark.asyncio
async def test_no_allowlist_means_no_enforcement(client: QuartClient):
    app.config.pop("ALLOWED_HOSTS", None)
    app.config.pop("ALLOWED_PATHS", None)
    response1 = await client.get(
        "/scan?type=python&path=/any/path",
        headers={"X-Test-Remote-Addr": "192.168.99.99"},
    )
    assert response1.status_code != 403
    response2 = await client.get(
        "/scan?type=python&path=/any/path",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response2.status_code != 403


@pytest.mark.asyncio
async def test_private_url_scan_is_blocked_by_default(client: QuartClient):
    response = await client.post(
        "/scan",
        json={"type": "python", "url": "http://127.0.0.1/internal/repo"},
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 400
    data = await response.get_json()
    assert "restricted address" in data["message"]


@pytest.mark.asyncio
async def test_private_url_scan_can_be_explicitly_allowed(client: QuartClient):
    app.config["ALLOW_PRIVATE_URLS"] = True
    response = await client.post(
        "/scan",
        json={"type": "python", "url": "http://127.0.0.1/internal/repo"},
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 400
    data = await response.get_json()
    assert "cdxgen server is required" in data["message"]


@pytest.mark.asyncio
async def test_scan_rejects_non_object_json_body_without_crashing(client: QuartClient):
    response = await client.post(
        "/scan?type=python",
        json=["unexpected"],
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 400
    data = await response.get_json()
    assert "path or url or a bom file upload is required" in data["message"]


@pytest.mark.asyncio
async def test_path_allowlist_ignores_non_object_json_body(client: QuartClient, allowed_dirs):
    safe_dir, _ = allowed_dirs
    app.config["ALLOWED_PATHS"] = [safe_dir]
    response = await client.post(
        "/scan?type=python",
        json=["path"],
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 400
    data = await response.get_json()
    assert "path or url or a bom file upload is required" in data["message"]


@pytest.mark.asyncio
async def test_uploaded_bom_rejects_invalid_utf8(client: QuartClient):
    response = await client.post(
        "/scan?type=python",
        files={
            "file": FileStorage(
                stream=io.BytesIO(b"\xff\xfe\x00\x01"),
                filename="sample.bom.json",
                content_type="application/json",
            )
        },
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 400
    data = await response.get_json()
    assert "valid UTF-8 JSON" in data["message"]


@pytest.mark.asyncio
async def test_uploaded_bom_size_limit_is_enforced(client: QuartClient):
    app.config["MAX_BOM_FILE_SIZE"] = 32
    response = await client.post(
        "/scan?type=python",
        files={
            "file": FileStorage(
                stream=io.BytesIO(b"{" + (b"a" * 128) + b"}"),
                filename="sample.bom.json",
                content_type="application/json",
            )
        },
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 400
    data = await response.get_json()
    assert "configured size limit" in data["message"]


def test_read_upload_with_limit_uses_bounded_reads():
    class TrackingStream(io.BytesIO):
        def __init__(self, payload):
            super().__init__(payload)
            self.read_sizes = []

        def read(self, size=-1):
            self.read_sizes.append(size)
            if size == -1:
                raise AssertionError("upload stream should not be read without a size limit")
            return super().read(size)

    stream = TrackingStream(b"{" + (b"a" * 128) + b"}")
    upload = FileStorage(
        stream=stream,
        filename="sample.bom.json",
        content_type="application/json",
    )

    upload_content, upload_error = simple_module._read_upload_with_limit(upload, 32)

    assert upload_content is None
    assert "configured size limit" in upload_error
    assert stream.read_sizes
    assert all(size != -1 for size in stream.read_sizes)
    assert max(stream.read_sizes) <= 33


def test_read_upload_with_limit_rejects_declared_size_before_reading():
    app.config["MAX_BOM_FILE_SIZE"] = 64

    class FailIfReadStream(io.BytesIO):
        def read(self, size=-1):
            raise AssertionError(
                "stream should not be read when declared size already exceeds limit"
            )

    upload = FileStorage(
        stream=FailIfReadStream(b'{"bomFormat":"CycloneDX"}'),
        filename="sample.bom.json",
        content_type="application/json",
        content_length=128,
    )

    upload_content, upload_error = simple_module._read_upload_with_limit(upload, 64)

    assert upload_content is None
    assert "configured size limit" in upload_error


@pytest.mark.asyncio
async def test_api_key_authentication_is_enforced(client: QuartClient):
    app.config["API_KEY"] = "super-secret"
    response = await client.get("/", headers={"X-Test-Remote-Addr": "127.0.0.1"})
    assert response.status_code == 401
    data = await response.get_json()
    assert "Authentication required" in data["message"]


@pytest.mark.asyncio
async def test_scan_existing_bom_path(client: QuartClient, tmp_path, monkeypatch):
    bom_path = tmp_path / "sample.bom.json"
    bom_path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": [],
            }
        ),
        encoding="utf-8",
    )
    calls = inject_scanner(monkeypatch, vulnerabilities=[])

    response = await client.get(
        f"/scan?type=python&path={bom_path}",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 200
    data = await response.get_json()
    assert data["bomFormat"] == "CycloneDX"
    assert calls, "the injected scanner was never called"


@pytest.mark.asyncio
async def test_scan_existing_bom_path_with_invalid_max_content_length(
    client: QuartClient, tmp_path, monkeypatch
):
    bom_path = tmp_path / "sample.bom.json"
    bom_path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": [],
            }
        ),
        encoding="utf-8",
    )
    calls = inject_scanner(monkeypatch, vulnerabilities=[])

    app.config["MAX_CONTENT_LENGTH"] = "not-an-integer"
    response = await client.get(
        f"/scan?type=python&path={bom_path}",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 200
    data = await response.get_json()
    assert data["bomFormat"] == "CycloneDX"
    assert calls, "the injected scanner was never called"


def _write_bom_with_components(bom_path: Path):
    bom_path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": [
                    {
                        "type": "library",
                        "name": "lodash",
                        "version": "4.17.20",
                        "purl": "pkg:npm/lodash@4.17.20",
                        "scope": "required",
                    },
                    {
                        "type": "library",
                        "name": "axios",
                        "version": "0.21.0",
                        "purl": "pkg:npm/axios@0.21.0",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )


@pytest.mark.asyncio
async def test_scan_passes_the_bom_path_to_the_injected_scanner(
    client: QuartClient, tmp_path, monkeypatch
):
    """The request hands the BOM it resolved to the injected scanner, which
    runs depscan's own pipeline on it. (The parsing of the package list from
    the BOM, which issue #515 was about, moved into that pipeline; the server
    no longer parses packages itself.)"""
    bom_path = tmp_path / "sample.bom.json"
    _write_bom_with_components(bom_path)

    calls = inject_scanner(monkeypatch, vulnerabilities=[])

    response = await client.get(
        f"/scan?type=js&path={bom_path}",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 200

    assert calls, "the injected scanner was never called"
    assert calls[0]["bom_file"] == str(bom_path)
    assert calls[0]["project_type"] == "js"
    assert calls[0]["suggest_mode"] is False
    assert calls[0]["fuzzy_search"] is False


@pytest.mark.asyncio
async def test_scan_forwards_suggest_and_fuzzy_flags_to_the_scanner(
    client: QuartClient, tmp_path, monkeypatch
):
    bom_path = tmp_path / "sample.bom.json"
    _write_bom_with_components(bom_path)

    calls = inject_scanner(monkeypatch, vulnerabilities=[])

    response = await client.get(
        f"/scan?type=js&suggest=true&fuzzy_search=true&path={bom_path}",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 200
    assert calls, "the injected scanner was never called"
    assert calls[0]["suggest_mode"] is True
    assert calls[0]["fuzzy_search"] is True


@pytest.mark.asyncio
async def test_scan_attaches_vulnerabilities_to_response(
    client: QuartClient, tmp_path, monkeypatch
):
    """When the injected scanner reports vulnerabilities, the /scan response
    BOM must carry a vulnerabilities array instead of echoing the input
    unchanged."""
    bom_path = tmp_path / "sample.bom.json"
    _write_bom_with_components(bom_path)

    sample_vulns = [{"id": "CVE-2021-23337", "ratings": [{"severity": "high"}]}]
    calls = inject_scanner(monkeypatch, vulnerabilities=sample_vulns)

    response = await client.get(
        f"/scan?type=js&path={bom_path}",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 200
    data = await response.get_json()
    assert data["vulnerabilities"] == sample_vulns
    assert calls, "the injected scanner was never called"


@pytest.mark.asyncio
async def test_scan_failure_returns_an_error_response(client: QuartClient, tmp_path, monkeypatch):
    """A scan that stops early raises inside the injected scanner; the
    request must fail instead of returning a BOM with no vulnerabilities."""
    bom_path = tmp_path / "sample.bom.json"
    _write_bom_with_components(bom_path)

    calls = inject_scanner(monkeypatch, error=RuntimeError("database is unusable"))

    response = await client.get(
        f"/scan?type=js&path={bom_path}",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 500
    data = await response.get_json()
    assert "Unable to scan the BOM file" in data["message"]
    assert calls, "the injected scanner was never called"


@pytest.mark.asyncio
async def test_scan_reports_dir_lives_under_the_server_temp_dir_and_is_cleaned(
    client: QuartClient, tmp_path
):
    bom_path = tmp_path / "sample.bom.json"
    _write_bom_with_components(bom_path)

    recorded = {}
    original = app.config.get("scan_bom")

    def scan_bom(bom_file, reports_dir, project_type, *, suggest_mode=False, fuzzy_search=False):
        recorded["reports_dir"] = reports_dir
        return []

    app.config["scan_bom"] = scan_bom
    try:
        response = await client.get(
            f"/scan?type=js&path={bom_path}",
            headers={"X-Test-Remote-Addr": "127.0.0.1"},
        )
        assert response.status_code == 200
        assert recorded, "the injected scanner was never called"
        server_temp_dir = simple_module._get_server_temp_dir()
        assert os.path.dirname(recorded["reports_dir"]) == server_temp_dir
        # The request cleans the scan's reports directory up with its other
        # temporary files.
        assert not os.path.exists(recorded["reports_dir"])
    finally:
        app.config.pop("scan_bom", None)
        if original is not None:
            app.config["scan_bom"] = original


@pytest.mark.asyncio
async def test_scan_without_a_scanner_fails_instead_of_returning_a_clean_bom(
    client: QuartClient, tmp_path
):
    bom_path = tmp_path / "sample.bom.json"
    _write_bom_with_components(bom_path)
    original = app.config.pop("scan_bom", None)
    try:
        response = await client.get(
            f"/scan?type=js&path={bom_path}",
            headers={"X-Test-Remote-Addr": "127.0.0.1"},
        )
        assert response.status_code == 500
        body = await response.get_json()
        assert "vulnerabilities" not in body
        assert body["error"] == "true"
    finally:
        if original is not None:
            app.config["scan_bom"] = original


@pytest.mark.asyncio
@pytest.mark.parametrize("profile", ["--output", "generic; rm -rf /", "unknown-profile", ""])
async def test_scan_rejects_unsupported_profile(client: QuartClient, tmp_path, profile):
    """The profile reaches cdxgen as a command line argument, so only the
    documented values may be accepted from a request."""
    bom_path = tmp_path / "sample.bom.json"
    _write_bom_with_components(bom_path)

    response = await client.post(
        "/scan",
        json={"type": "js", "path": str(bom_path), "profile": profile},
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    if profile == "":
        # An empty profile is ignored and the default is used.
        assert response.status_code != 400
        return
    assert response.status_code == 400
    data = await response.get_json()
    assert "profile must be one of" in data["message"]


@pytest.mark.asyncio
async def test_scan_accepts_supported_profile(client: QuartClient, tmp_path, monkeypatch):
    bom_path = tmp_path / "sample.bom.json"
    _write_bom_with_components(bom_path)
    calls = inject_scanner(monkeypatch, vulnerabilities=[])

    response = await client.get(
        f"/scan?type=js&path={bom_path}&profile=appsec",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 200
    assert calls, "the injected scanner was never called"


@pytest.mark.asyncio
async def test_scan_query_profile_is_validated(client: QuartClient, tmp_path):
    bom_path = tmp_path / "sample.bom.json"
    _write_bom_with_components(bom_path)
    response = await client.get(
        f"/scan?type=js&path={bom_path}&profile=--deep",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 400
    data = await response.get_json()
    assert "profile must be one of" in data["message"]


@pytest.mark.asyncio
async def test_url_with_embedded_credentials_is_rejected(client: QuartClient):
    response = await client.post(
        "/scan",
        json={"type": "js", "url": "https://user:token@example.com/repo.git"},
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 400
    data = await response.get_json()
    assert "embedded credentials" in data["message"]


def test_validate_remote_url_accepts_plain_public_url():
    is_valid, message = simple_module._validate_remote_url(
        "https://github.com/owasp-dep-scan/dep-scan.git",
        simple_module.allowed_git_schemes,
        False,
    )
    assert is_valid
    assert message == ""


@pytest.mark.asyncio
async def test_scan_path_is_revalidated_after_dispatch(client: QuartClient, tmp_path, monkeypatch):
    """A path that passes the initial allowlist check must be checked again
    before it is read, so a symlink planted inside an allowed directory in the
    meantime cannot redirect the scan."""
    safe_dir = tmp_path / "safe"
    safe_dir.mkdir()
    secret = tmp_path / "secret.bom.json"
    secret.write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"}), encoding="utf-8"
    )
    bom_link = safe_dir / "sample.bom.json"
    bom_link.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"}), "utf-8")

    app.config["ALLOWED_PATHS"] = [str(safe_dir)]

    original_is_allowed = simple_module._is_allowed_scan_path
    calls = {"count": 0}

    def swap_after_first_check(path, allowed_paths):
        calls["count"] += 1
        if calls["count"] == 1:
            return original_is_allowed(path, allowed_paths)
        # Simulate the path now resolving outside the allowed tree.
        bom_link.unlink()
        _symlink_or_skip(bom_link, secret)
        return original_is_allowed(path, allowed_paths)

    monkeypatch.setattr(simple_module, "_is_allowed_scan_path", swap_after_first_check)

    response = await client.get(
        f"/scan?type=js&path={bom_link}",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 403
    data = await response.get_json()
    assert "Path not allowed" in data["message"]
    assert calls["count"] > 1


@pytest.mark.asyncio
async def test_uploaded_bom_is_not_blocked_by_path_allowlist(
    client: QuartClient, tmp_path, monkeypatch
):
    """An upload is staged in the server's own temporary directory, so the
    allowlist configured for caller supplied paths must not reject it."""
    safe_dir = tmp_path / "safe"
    safe_dir.mkdir()
    app.config["ALLOWED_PATHS"] = [str(safe_dir)]

    calls = inject_scanner(monkeypatch, vulnerabilities=[])

    payload = json.dumps(
        {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": []}
    ).encode("utf-8")
    response = await client.post(
        "/scan?type=js",
        files={
            "file": FileStorage(
                stream=io.BytesIO(payload),
                filename="sample.bom.json",
                content_type="application/json",
            )
        },
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 200
    data = await response.get_json()
    assert data["bomFormat"] == "CycloneDX"
    assert calls, "the injected scanner was never called"


def test_server_temp_dir_is_private_and_reused():
    app.config.pop("SERVER_TEMP_DIR", None)
    temp_dir = simple_module._get_server_temp_dir()
    try:
        assert os.path.isdir(temp_dir)
        assert os.path.basename(temp_dir).startswith(simple_module.SERVER_TEMP_DIR_PREFIX)
        if os.name != "nt":
            # Windows reports 0o777 for every directory and protects the
            # directory through the ACL it inherits from the user's TEMP.
            assert oct(os.stat(temp_dir).st_mode & 0o777) == oct(0o700)
        assert simple_module._get_server_temp_dir() == temp_dir
    finally:
        app.config.pop("SERVER_TEMP_DIR", None)
        os.rmdir(temp_dir)


@pytest.mark.asyncio
async def test_uploaded_bom_is_staged_in_private_temp_dir(client: QuartClient, monkeypatch):
    staged_paths = []
    original_file_write = simple_module.file_write

    def tracking_file_write(path, content, *args, **kwargs):
        staged_paths.append(path)
        return original_file_write(path, content, *args, **kwargs)

    monkeypatch.setattr(simple_module, "file_write", tracking_file_write)

    calls = inject_scanner(monkeypatch, vulnerabilities=[])

    payload = json.dumps(
        {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": []}
    ).encode("utf-8")
    response = await client.post(
        "/scan?type=js",
        files={
            "file": FileStorage(
                stream=io.BytesIO(payload),
                filename="sample.bom.json",
                content_type="application/json",
            )
        },
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 200
    assert staged_paths
    assert os.path.dirname(staged_paths[0]) == simple_module._get_server_temp_dir()
    # The staged upload is what the scanner receives.
    assert calls, "the injected scanner was never called"
    assert calls[0]["bom_file"] == staged_paths[0]


@pytest.mark.asyncio
async def test_generated_bom_outside_temp_dir_is_rejected(client: QuartClient, tmp_path):
    """Only a BOM written inside the directory created for the request may be
    read back and returned to the caller."""
    project_dir = tmp_path / "project"
    project_dir.mkdir()
    stray_bom = tmp_path / "stray.bom.json"
    stray_bom.write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"}), encoding="utf-8"
    )

    def create_bom(bom_file, _source_dir, _options):
        return type("BOMStatus", (), {"success": True, "primary": str(stray_bom)})()

    app.config["create_bom"] = create_bom

    response = await client.get(
        f"/scan?type=js&path={project_dir}",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 500
    data = await response.get_json()
    assert "unexpected location" in data["message"]


@pytest.mark.asyncio
async def test_generated_bom_inside_temp_dir_is_accepted(
    client: QuartClient, tmp_path, monkeypatch
):
    project_dir = tmp_path / "project"
    project_dir.mkdir()

    def create_bom(bom_file, _source_dir, _options):
        with open(bom_file, "w", encoding="utf-8") as fp:
            json.dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}, fp)
        return type("BOMStatus", (), {"success": True, "primary": bom_file})()

    app.config["create_bom"] = create_bom
    calls = inject_scanner(monkeypatch, vulnerabilities=[])

    response = await client.get(
        f"/scan?type=js&path={project_dir}",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 200
    data = await response.get_json()
    assert data["bomFormat"] == "CycloneDX"


def test_is_path_within_resolves_symlinks(tmp_path):
    parent = tmp_path / "parent"
    parent.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("data", encoding="utf-8")
    inside = parent / "inside.txt"
    inside.write_text("data", encoding="utf-8")
    escaping_link = parent / "escape.txt"
    _symlink_or_skip(escaping_link, outside)

    assert simple_module._is_path_within(str(inside), str(parent))
    assert not simple_module._is_path_within(str(escaping_link), str(parent))
    assert not simple_module._is_path_within(str(outside), str(parent))


def test_revalidate_scan_path_is_a_noop_without_allowlist():
    app.config.pop("ALLOWED_PATHS", None)
    assert simple_module._revalidate_scan_path("/etc/passwd")


def test_run_server_refuses_non_local_bind_without_auth(monkeypatch):
    called = {"run": False}

    def fake_run(**_kwargs):
        called["run"] = True

    monkeypatch.setattr(app, "run", fake_run)
    app.config["API_KEY"] = None
    app.config["ALLOW_UNAUTHENTICATED_BIND"] = False

    result = run_server(ServerOptions(server_host="0.0.0.0", server_port=7070))

    assert result is False
    assert called["run"] is False


@pytest.mark.asyncio
async def test_index_endpoint(client: QuartClient):
    response = await client.get("/")
    assert response.status_code == 200
    data = await response.get_json()
    assert data == {}
    assert response.headers.get("X-Content-Type-Options") == "nosniff"


def _recording_create_bom(calls):
    def create_bom(bom_file, source_dir, options):
        calls.append(source_dir)
        return type("BOMStatus", (), {"success": False, "primary": None})()

    return create_bom


@pytest.mark.asyncio
async def test_scan_rejects_a_path_that_does_not_exist(client: QuartClient, tmp_path):
    calls = []
    app.config["create_bom"] = _recording_create_bom(calls)
    response = await client.get(
        "/scan",
        query_string={"type": "python", "path": str(tmp_path / "missing")},
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 400
    data = await response.get_json()
    assert data["message"] == simple_module.PATH_NOT_FOUND_MESSAGE
    assert calls == []


@pytest.mark.asyncio
async def test_scan_with_url_does_not_hand_an_arbitrary_path_to_cdxgen(client: QuartClient):
    """GHSA-xpgh-m7fj-jqq9: with a url, the path used to reach the local cdxgen
    without being checked, and on Windows cmd.exe ran the text after '&'."""
    calls = []
    app.config["create_bom"] = _recording_create_bom(calls)
    app.config["ALLOW_PRIVATE_URLS"] = True
    response = await client.get(
        "/scan",
        query_string={
            "type": "python",
            "url": "http://127.0.0.1/internal/repo",
            "path": "pwn&cd>marker.txt",
        },
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 400
    data = await response.get_json()
    assert data["message"] == simple_module.PATH_NOT_FOUND_MESSAGE
    assert calls == []


@pytest.mark.asyncio
async def test_scan_of_an_existing_directory_still_reaches_create_bom(
    client: QuartClient, tmp_path
):
    project_dir = tmp_path / "my project (1)"
    project_dir.mkdir()
    calls = []
    app.config["create_bom"] = _recording_create_bom(calls)
    await client.get(
        "/scan",
        query_string={"type": "python", "path": str(project_dir)},
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert calls == [str(project_dir)]


@pytest.mark.asyncio
async def test_scan_is_told_which_paths_the_server_may_read(client: QuartClient, tmp_path):
    """A BOM can name a file outside the scanned directory, which the scan
    reads only below the allowed paths."""
    received = []

    def create_bom(_bom_file, _source_dir, options):
        received.append(options["allowed_paths"])
        return type("BOMStatus", (), {"success": False, "primary": None})()

    app.config["create_bom"] = create_bom
    app.config["ALLOWED_PATHS"] = [str(tmp_path)]
    await client.get(
        "/scan",
        query_string={"type": "dotnet", "path": str(tmp_path)},
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert received == [[str(tmp_path)]]


@pytest.mark.asyncio
async def test_scan_with_cdxgen_server_still_forwards_the_path(client: QuartClient):
    """A cdxgen server resolves the path on its own host, so it is not checked here."""
    calls = []
    app.config["create_bom"] = _recording_create_bom(calls)
    app.config["CDXGEN_SERVER_URL"] = "http://cdxgen:9090"
    app.config["ALLOW_PRIVATE_URLS"] = True
    await client.get(
        "/scan",
        query_string={
            "type": "python",
            "url": "http://127.0.0.1/internal/repo",
            "path": "/app/project",
        },
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert calls == ["/app/project"]


# Cross-site requests and DNS rebinding. A page in the operator's browser can
# send GET and simple POST requests to a loopback server, and a rebound domain
# can read the responses, so both are refused when they would reach /scan.

LOCAL = {"X-Test-Remote-Addr": "127.0.0.1"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers",
    [
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-site"},
        {"Sec-Fetch-Site": "Cross-Site"},
        {"Origin": "https://evil.example"},
        {"Origin": "http://localhost:3000"},
        {"Origin": "null"},
        {"Origin": ""},
        {"Origin": "http://[::1"},
    ],
)
async def test_cross_site_requests_are_refused(client: QuartClient, tmp_path, headers):
    calls = []
    app.config["create_bom"] = _recording_create_bom(calls)
    response = await client.get(
        "/scan",
        query_string={"type": "python", "path": str(tmp_path)},
        headers={**LOCAL, "Host": "localhost:7070", **headers},
    )
    assert response.status_code == 403
    data = await response.get_json()
    assert data["message"] == simple_module.CROSS_SITE_MESSAGE
    assert calls == []


@pytest.mark.asyncio
async def test_cross_site_requests_are_refused_even_with_an_api_key(client: QuartClient):
    app.config["API_KEY"] = "secret"
    response = await client.get(
        "/",
        headers={**LOCAL, "X-API-Key": "secret", "Sec-Fetch-Site": "cross-site"},
    )
    assert response.status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Sec-Fetch-Site": "none"},
        {"Sec-Fetch-Site": "same-origin"},
        {"Origin": "http://localhost:7070"},
        {"Origin": "http://LOCALHOST:7070", "Sec-Fetch-Site": "same-origin"},
        # A reverse proxy that rewrites Host: Sec-Fetch-Site decides.
        {"Origin": "https://depscan.example", "Sec-Fetch-Site": "same-origin"},
    ],
)
async def test_api_clients_and_same_origin_requests_are_allowed(client: QuartClient, headers):
    response = await client.get("/", headers={**LOCAL, "Host": "localhost:7070", **headers})
    assert response.status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "localhost:7070",
        "LOCALHOST.:7070",
        "app.localhost:7070",
        "127.0.0.1:7070",
        "127.0.0.2",
        "[::1]:7070",
        "10.1.2.3:7070",
    ],
)
async def test_loopback_names_and_ip_literals_are_trusted_hosts(client: QuartClient, host):
    response = await client.get("/", headers={**LOCAL, "Host": host})
    assert response.status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "host",
    ["rebind.evil.example:7070", "evil.example", "localhost.evil.example", "a b"],
)
async def test_other_host_names_are_refused_without_an_api_key(
    client: QuartClient, tmp_path, host
):
    calls = []
    app.config["create_bom"] = _recording_create_bom(calls)
    response = await client.get(
        "/scan",
        query_string={"type": "python", "path": str(tmp_path)},
        headers={**LOCAL, "Host": host},
    )
    assert response.status_code == 403
    data = await response.get_json()
    assert data["message"] == simple_module.UNTRUSTED_HOST_HEADER_MESSAGE
    assert calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "configured",
    ["depscan.internal, Scanner.Example.", ["depscan.internal", "scanner.example"]],
)
async def test_trusted_host_names_can_be_configured(client: QuartClient, configured):
    app.config["TRUSTED_HOST_NAMES"] = configured
    for host in ("depscan.internal:7070", "scanner.example"):
        response = await client.get("/", headers={**LOCAL, "Host": host})
        assert response.status_code == 200, host
    response = await client.get("/", headers={**LOCAL, "Host": "other.example"})
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_any_host_name_is_accepted_with_an_api_key(client: QuartClient):
    app.config["API_KEY"] = "secret"
    response = await client.get(
        "/", headers={**LOCAL, "Host": "depscan.example.com", "X-API-Key": "secret"}
    )
    assert response.status_code == 200
    response = await client.get("/", headers={**LOCAL, "Host": "depscan.example.com"})
    assert response.status_code == 401


def test_run_server_reads_trusted_host_names_from_the_environment(monkeypatch):
    monkeypatch.setenv("DEPSCAN_SERVER_TRUSTED_HOST_NAMES", "depscan.internal")
    monkeypatch.setattr(app, "run", lambda **kwargs: None)
    app.config.pop("TRUSTED_HOST_NAMES", None)
    try:
        run_server(ServerOptions(server_host="127.0.0.1"))
        assert simple_module._trusted_host_names() == {"depscan.internal"}
    finally:
        app.config.pop("TRUSTED_HOST_NAMES", None)


@pytest.mark.parametrize("host", ["[::1", "[not-an-ip]:80", ":7070", "  "])
def test_malformed_host_headers_are_not_trusted(host):
    assert not simple_module._is_trusted_host_header(host, set())


def test_missing_host_header_is_accepted():
    # HTTP/1.0 clients may leave Host out; browsers always send it.
    assert simple_module._is_trusted_host_header(None, set())
    assert simple_module._is_trusted_host_header("", set())


@pytest.mark.asyncio
@pytest.mark.parametrize("project_type", ["--server", "-t", "--generate-key-and-sign", ".x", "+x"])
async def test_project_types_cannot_become_cdxgen_options(
    client: QuartClient, tmp_path, project_type
):
    calls = []
    app.config["create_bom"] = _recording_create_bom(calls)
    response = await client.get(
        "/scan", query_string={"type": project_type, "path": str(tmp_path)}, headers=LOCAL
    )
    assert response.status_code == 400
    assert calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        {"type": "python", "path": 3},
        {"type": "python", "path": ["x"]},
        {"type": "python", "path": {"a": 1}},
        {"type": "python", "url": 5},
        {"type": ["python"], "path": "/tmp"},
    ],
)
async def test_non_string_scan_parameters_are_rejected(client: QuartClient, body):
    calls = []
    app.config["create_bom"] = _recording_create_bom(calls)
    response = await client.post("/scan", json=body, headers=LOCAL)
    assert response.status_code == 400
    assert calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path",
    [
        "--project-name=x",
        "-o",
        "pkg:npm/left-pad@1.3.0",
        "https://127.0.0.1:9999/r.git",
        "git+ssh://host/repo",
        "git@github.com:owner/repo.git",
    ],
)
async def test_paths_that_cdxgen_would_read_as_options_or_urls_are_rejected(
    client: QuartClient, path
):
    calls = []
    app.config["create_bom"] = _recording_create_bom(calls)
    app.config["ALLOW_PRIVATE_URLS"] = True
    for query in (
        {"type": "python", "path": path},
        {"type": "python", "path": path, "url": "http://127.0.0.1/internal/repo"},
    ):
        response = await client.get("/scan", query_string=query, headers=LOCAL)
        assert response.status_code == 400, query
        data = await response.get_json()
        assert data["message"] == simple_module.PATH_NOT_FOUND_MESSAGE
    # Not forwarded to a cdxgen server either.
    app.config["CDXGEN_SERVER_URL"] = "http://cdxgen:9090"
    response = await client.get(
        "/scan",
        query_string={"type": "python", "path": path, "url": "http://127.0.0.1/internal/repo"},
        headers=LOCAL,
    )
    assert response.status_code == 400
    assert calls == []


@pytest.mark.asyncio
async def test_existing_path_is_resolved_before_it_is_passed_on(client: QuartClient, tmp_path):
    project_dir = tmp_path / "project"
    project_dir.mkdir()
    (tmp_path / "other").mkdir()
    calls = []
    app.config["create_bom"] = _recording_create_bom(calls)
    await client.get(
        "/scan",
        query_string={"type": "python", "path": str(tmp_path / "other" / ".." / "project")},
        headers=LOCAL,
    )
    assert calls == [os.path.realpath(project_dir)]


@pytest.mark.asyncio
async def test_generated_bom_is_not_blocked_by_the_path_allowlist(
    client: QuartClient, tmp_path, monkeypatch
):
    """With ALLOWED_PATHS set, scans that generate a BOM used to fail with 403
    because the BOM in the server's temporary directory was rechecked against
    the allowlist."""
    project_dir = tmp_path / "project"
    project_dir.mkdir()
    app.config["ALLOWED_PATHS"] = [str(tmp_path)]

    def create_bom(bom_file, _source_dir, _options):
        with open(bom_file, "w", encoding="utf-8") as fp:
            json.dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}, fp)
        return type("BOMStatus", (), {"success": True, "primary": bom_file})()

    app.config["create_bom"] = create_bom
    calls = inject_scanner(monkeypatch, vulnerabilities=[])
    response = await client.get(
        "/scan", query_string={"type": "js", "path": str(project_dir)}, headers=LOCAL
    )
    assert response.status_code == 200
    # A BOM file named by the caller is still checked.
    outside = tmp_path.parent / f"{tmp_path.name}-outside.json"
    outside.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"}))
    try:
        response = await client.get(
            "/scan", query_string={"type": "js", "path": str(outside)}, headers=LOCAL
        )
        assert response.status_code == 403
    finally:
        outside.unlink()


@pytest.mark.asyncio
async def test_query_scans_need_json_when_not_on_loopback(client: QuartClient, tmp_path):
    """Browsers do not send Sec-Fetch-Site to plain-HTTP names such as
    depscan.internal, so an <img> pointing there carries no cross-site marker."""
    calls = []
    app.config["create_bom"] = _recording_create_bom(calls)
    app.config["TRUSTED_HOST_NAMES"] = "depscan.internal"
    remote = {**LOCAL, "Host": "depscan.internal:7070"}
    for query in (
        {"type": "python", "path": str(tmp_path)},
        {"type": "python", "url": "https://github.com/owasp-dep-scan/dep-scan"},
    ):
        response = await client.get("/scan", query_string=query, headers=remote)
        assert response.status_code == 403
        data = await response.get_json()
        assert data["message"] == simple_module.QUERY_SCAN_NEEDS_JSON_MESSAGE
    # An IP literal that is not loopback, as with an unauthenticated LAN bind.
    response = await client.get(
        "/scan",
        query_string={"type": "python", "path": str(tmp_path)},
        headers={**LOCAL, "Host": "10.1.2.3:7070"},
    )
    assert response.status_code == 403
    assert calls == []
    # A JSON body needs a CORS preflight, which a cross-site page cannot get.
    await client.post("/scan", json={"type": "python", "path": str(tmp_path)}, headers=remote)
    assert calls == [os.path.realpath(tmp_path)]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "host", ["localhost:7070", "127.0.0.1:7070", "[::1]:7070", "[::ffff:127.0.0.1]"]
)
async def test_query_scans_still_work_on_loopback(client: QuartClient, tmp_path, host):
    calls = []
    app.config["create_bom"] = _recording_create_bom(calls)
    await client.get(
        "/scan",
        query_string={"type": "python", "path": str(tmp_path)},
        headers={**LOCAL, "Host": host},
    )
    assert calls == [os.path.realpath(tmp_path)]


@pytest.mark.asyncio
async def test_query_scans_work_on_any_host_with_an_api_key(client: QuartClient, tmp_path):
    calls = []
    app.config["create_bom"] = _recording_create_bom(calls)
    app.config["API_KEY"] = "secret"
    await client.get(
        "/scan",
        query_string={"type": "python", "path": str(tmp_path)},
        headers={**LOCAL, "Host": "depscan.example.com", "X-API-Key": "secret"},
    )
    assert calls == [os.path.realpath(tmp_path)]


@pytest.mark.parametrize(
    "path",
    [
        r"\\attacker\share\x",
        "//attacker/share/x",
        r"\\?\C:\Windows\win.ini",
        r"\\.\pipe\x",
        r"\??\UNC\attacker\share",
        r"/\attacker\share",
        "CON",
        r"C:\work\nul.txt",
        r"C:\work\COM1\x",
        "LPT\u00b9",
        r"C:\work\aux .json",
    ],
)
def test_windows_network_and_device_paths_are_detected(path):
    assert simple_module._is_windows_remote_or_device_path(path)


@pytest.mark.parametrize(
    "path", [r"C:\work\project", r"C:\work\console\x", r"\work\x", "relative\\dir", "COM10"]
)
def test_ordinary_windows_paths_are_not_flagged(path):
    assert not simple_module._is_windows_remote_or_device_path(path)


@pytest.mark.asyncio
async def test_windows_network_paths_are_refused_before_any_file_access(
    client: QuartClient, monkeypatch
):
    checked = []
    monkeypatch.setattr(simple_module, "_is_windows_remote_or_device_path", lambda p: True)
    monkeypatch.setattr(simple_module.sys, "platform", "win32")
    monkeypatch.setattr(
        simple_module, "_is_allowed_scan_path", lambda p, a: checked.append(p) or True
    )
    app.config["ALLOWED_PATHS"] = ["/allowed"]
    response = await client.get(
        "/scan", query_string={"type": "python", "path": "//attacker/share"}, headers=LOCAL
    )
    assert response.status_code == 403
    assert checked == []


# ---------------------------------------------------------------------------
# Server requests reach golem for Go projects, with cgo off
# ---------------------------------------------------------------------------


def _wire_real_create_bom(monkeypatch, project_dir):
    """Wire the app to the real ``depscan.lib.bom.create_bom`` and stub the
    cdxgen generator so the request reaches the reachability stage without
    spawning cdxgen.

    The real server wiring injects exactly this function (see
    ``depscan.lib.pipeline.build_context``); the stub generator writes the
    minimal BOM create_bom needs to consider the generation successful.
    """
    from depscan.lib import bom as bom_mod

    class FakeCdxgenGenerator:
        def __init__(self, source_dir, bom_file, logger=None, options=None):
            self.bom_file = bom_file

        def generate(self):
            with open(self.bom_file, "w", encoding="utf-8") as fp:
                json.dump(
                    {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.6",
                        "version": 1,
                        "metadata": {
                            "component": {
                                "type": "application",
                                "name": "github.com/example/app",
                                "version": "v0.1.0",
                            }
                        },
                        "components": [],
                    },
                    fp,
                )
            return bom_mod.BomResult(
                success=True, bom_files=[self.bom_file], primary=self.bom_file
            )

    monkeypatch.setattr(bom_mod, "CdxgenGenerator", FakeCdxgenGenerator)
    # Without this, create_bom probes the real cdxgen CLI for its version.
    monkeypatch.setattr(bom_mod, "_local_cdxgen_found", lambda logger=None: True)
    app.config["create_bom"] = bom_mod.create_bom


@pytest.mark.asyncio
async def test_go_scan_request_reaches_golem_without_a_cgo_opt_in(client, monkeypatch, tmp_path):
    """A request for a Go directory reaches run_golem through the real
    create_bom, with no cgo opt-in in the options the server builds.

    The server assembles its options from the request alone, so nothing in
    them can carry a [tools.golem] cgo opt-in; run_golem must be called with the hardened
    default. The stubbed runner fails the run (it writes no report), which the
    fallback degrades from without failing the request."""
    from xbom_lib import golem as golem_mod

    project_dir = tmp_path / "go-project"
    project_dir.mkdir()
    _wire_real_create_bom(monkeypatch, project_dir)
    inject_scanner(monkeypatch, vulnerabilities=[])

    calls = []

    def fake_run_golem(src_dir, out_path, **kwargs):
        calls.append({"src_dir": src_dir, "kwargs": kwargs})
        return golem_mod.GolemResult(success=False, command_output="stubbed")

    monkeypatch.setattr(golem_mod, "run_golem", fake_run_golem)

    response = await client.get(
        f"/scan?type=go&path={project_dir}",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 200
    assert len(calls) == 1, "the golem fallback was not reached for a Go request"
    assert calls[0]["src_dir"] == str(project_dir)
    # The opt-in is a CLI-level decision; the server never sets it.
    assert calls[0]["kwargs"].get("allow_cgo") is False


@pytest.mark.asyncio
async def test_go_scan_request_runs_golem_with_cgo_disabled(client, monkeypatch, tmp_path):
    """The golem subprocess the server path ends up starting runs with
    CGO_ENABLED=0 and without the host's CGO_*_ALLOW values, even when the
    server process itself carries them."""
    from xbom_lib import golem as golem_mod

    project_dir = tmp_path / "go-project"
    project_dir.mkdir()
    _wire_real_create_bom(monkeypatch, project_dir)
    inject_scanner(monkeypatch, vulnerabilities=[])
    monkeypatch.setenv("CGO_ENABLED", "1")
    monkeypatch.setenv("CGO_CFLAGS_ALLOW", ".*")

    captured = {}

    def fake_run(full_cmd, **kwargs):
        captured["env"] = kwargs.get("env", {})
        from subprocess import CompletedProcess

        if "version" in [str(part) for part in full_cmd]:
            return CompletedProcess(
                args=full_cmd, returncode=0, stdout="go version go1.26.10 linux/amd64", stderr=""
            )
        return CompletedProcess(args=full_cmd, returncode=1, stdout="stubbed", stderr="")

    monkeypatch.setattr(golem_mod, "find_golem_binary", lambda logger=None: "/tmp/golem")
    monkeypatch.setattr(golem_mod, "go_toolchain_available", lambda logger=None: True)
    monkeypatch.setattr(golem_mod, "get_golem_version", lambda binary, logger=None: "2.5.2")
    monkeypatch.setattr("subprocess.run", fake_run)

    response = await client.get(
        f"/scan?type=go&path={project_dir}",
        headers={"X-Test-Remote-Addr": "127.0.0.1"},
    )
    assert response.status_code == 200
    assert captured["env"]["CGO_ENABLED"] == "0"
    assert "CGO_CFLAGS_ALLOW" not in captured["env"]


SIMPLE_BOM = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}


@pytest.fixture
def run_server_without_listening(client, monkeypatch):
    """Run ``run_server`` for its configuration only."""
    monkeypatch.setattr(app, "run", lambda **kwargs: None)
    monkeypatch.delenv("DEPSCAN_SERVER_MAX_CONTENT_LENGTH", raising=False)

    def start(**options):
        run_server(ServerOptions(server_host="127.0.0.1", server_port=7070, **options))

    yield start
    app.config["MAX_CONTENT_LENGTH"] = None


@pytest.mark.parametrize("configured", ["/srv/a,/srv/b", " /srv/a , /srv/b ,"])
def test_run_server_splits_a_string_allowlist_of_paths(run_server_without_listening, configured):
    app.config["ALLOWED_PATHS"] = configured
    run_server_without_listening()
    assert app.config["ALLOWED_PATHS"] == [os.path.realpath(p) for p in ("/srv/a", "/srv/b")]
    assert not simple_module._revalidate_scan_path("/etc/hosts")
    assert simple_module._revalidate_scan_path("/srv/b/project")


@pytest.mark.asyncio
async def test_host_allowlist_from_a_string_matches_whole_addresses(
    client: QuartClient, run_server_without_listening
):
    app.config["ALLOWED_HOSTS"] = "10.0.0.1,10.0.0.2"
    run_server_without_listening()
    allowed = await client.get("/", headers={"X-Test-Remote-Addr": "10.0.0.2"})
    substring = await client.get("/", headers={"X-Test-Remote-Addr": "0.0.0.2"})
    assert (allowed.status_code, substring.status_code) == (200, 403)


def test_command_line_allowlists_win_over_the_environment(run_server_without_listening):
    app.config["ALLOWED_PATHS"] = "/from-environment"
    app.config["ALLOWED_HOSTS"] = "192.0.2.1"
    run_server_without_listening(allowed_paths=["/from-cli"], allowed_hosts=["192.0.2.2"])
    assert app.config["ALLOWED_PATHS"] == [os.path.realpath("/from-cli")]
    assert app.config["ALLOWED_HOSTS"] == ["192.0.2.2"]


def test_an_empty_allowlist_string_is_not_set(run_server_without_listening):
    app.config["ALLOWED_PATHS"] = ""
    app.config["ALLOWED_HOSTS"] = ""
    run_server_without_listening()
    assert "ALLOWED_PATHS" not in app.config
    assert "ALLOWED_HOSTS" not in app.config


@pytest.mark.asyncio
@pytest.mark.parametrize("configured", [5, True, {"/": 1}, ["/", 1], "/"])
async def test_an_unreadable_allowlist_refuses_everything(client: QuartClient, configured):
    """Without ``run_server`` even a string is unreadable."""
    app.config["ALLOWED_PATHS"] = configured
    assert not simple_module._revalidate_scan_path("/etc/hosts")
    response = await client.get("/scan?type=js&path=/etc/hosts")
    assert response.status_code == 403
    app.config.pop("ALLOWED_PATHS")
    app.config["ALLOWED_HOSTS"] = configured
    response = await client.get("/", headers={"X-Test-Remote-Addr": "/"})
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_a_failing_create_bom_returns_a_json_error(client: QuartClient, tmp_path):
    def create_bom(_bom_file, _source_dir, _options):
        raise RuntimeError("secret-marker")

    app.config["create_bom"] = create_bom
    response = await client.get("/scan", query_string={"type": "js", "path": str(tmp_path)})
    assert response.status_code == 500
    assert response.content_type == "application/json"
    assert "secret-marker" not in await response.get_data(as_text=True)
    assert (await response.get_json())["error"] == "true"


@pytest.mark.asyncio
@pytest.mark.parametrize("fails", [False, True])
async def test_files_written_beside_a_generated_bom_are_removed(
    client: QuartClient, tmp_path, monkeypatch, fails
):
    written = []

    def create_bom(bom_file, _source_dir, _options):
        directory = os.path.dirname(bom_file)
        os.makedirs(os.path.join(directory, "analysis"))
        for path in (bom_file, f"{bom_file}.introspection.json", f"{directory}/analysis/a.json"):
            Path(path).write_text(json.dumps(SIMPLE_BOM), encoding="utf-8")
        written.append(directory)
        if fails:
            raise RuntimeError("stopped")
        return type("BOMStatus", (), {"success": True, "primary": bom_file})()

    app.config["create_bom"] = create_bom
    inject_scanner(monkeypatch)
    for _ in range(2):
        response = await client.get("/scan", query_string={"type": "js", "path": str(tmp_path)})
        assert response.status_code == (500 if fails else 200)
    assert len(set(written)) == 2
    for directory in written:
        assert os.path.dirname(directory) == simple_module._get_server_temp_dir()
        assert not os.path.exists(directory)


def test_server_temp_dir_is_removed_at_exit(monkeypatch):
    registered = []
    monkeypatch.setattr(
        simple_module.atexit, "register", lambda *a, **k: registered.append((a, k))
    )
    monkeypatch.delitem(app.config, "SERVER_TEMP_DIR", raising=False)
    temp_dir = simple_module._get_server_temp_dir()
    ((function, path), kwargs), *_ = registered
    function(path, **kwargs)
    assert path == temp_dir
    assert not os.path.exists(temp_dir)


@pytest.mark.parametrize(
    "address",
    [
        "100.64.0.1",
        "100.127.255.254",
        "10.0.0.1",
        "::1",
        "::ffff:100.64.0.1",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",
        "64:ff9b::6440:1",
        "64:ff9b::808:808",
        "2002:a00:1::",
        "2002:6440:1::",
        "224.0.0.1",
    ],
)
def test_restricted_addresses(address):
    assert simple_module._is_private_or_local_ip(address)


@pytest.mark.parametrize(
    "address", ["8.8.8.8", "100.63.255.255", "100.128.0.1", "2606:4700::1111"]
)
def test_public_addresses(address):
    assert not simple_module._is_private_or_local_ip(address)


@pytest.mark.parametrize("configured", [None, 16 * 1024 * 1024, "not-a-number"])
def test_upload_limit_defaults_to_the_documented_value(run_server_without_listening, configured):
    app.config["MAX_CONTENT_LENGTH"] = configured
    run_server_without_listening(max_content_length=None)
    assert app.config["MAX_CONTENT_LENGTH"] == 104857600


@pytest.mark.parametrize("configured", [1024, 16 * 1024 * 1024])
def test_upload_limit_from_the_environment_is_kept(
    run_server_without_listening, monkeypatch, configured
):
    monkeypatch.setenv("DEPSCAN_SERVER_MAX_CONTENT_LENGTH", str(configured))
    app.config["MAX_CONTENT_LENGTH"] = configured
    run_server_without_listening(max_content_length=None)
    assert app.config["MAX_CONTENT_LENGTH"] == configured


@pytest.mark.parametrize("key", ["0", "12345", "1e5", "true", "null", "plain-key"])
def test_run_server_keeps_the_api_key_as_written(run_server_without_listening, monkeypatch, key):
    monkeypatch.setenv("DEPSCAN_SERVER_API_KEY", key)
    monkeypatch.setitem(app.config, "API_KEY", None)
    app.config.from_prefixed_env(prefix="DEPSCAN_SERVER")
    run_server_without_listening()
    assert app.config["API_KEY"] == key
