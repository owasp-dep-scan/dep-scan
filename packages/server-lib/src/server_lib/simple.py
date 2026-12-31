import atexit
import contextlib
import ipaddress
import json
import os
import re
import shutil
import socket
import sys
import tempfile
from hmac import compare_digest
from typing import cast
from urllib.parse import urlparse, urlsplit

from analysis_lib.config import SUPPORTED_BOM_PROFILES
from custom_json_diff.lib.utils import file_write
from quart import Quart, request
from server_lib import ServerOptions
from vdb.lib import search

app = Quart(f"dep-scan server ({__name__})", static_folder=None)
app.config.from_prefixed_env(prefix="DEPSCAN_SERVER")
app.config["PROVIDE_AUTOMATIC_OPTIONS"] = True


def get_allowed_git_schemes(default_schemes=None):
    if default_schemes is None:
        default_schemes = {"http", "https", "git", "git+http", "git+https"}
    env_var_value = os.getenv("DEPSCAN_SERVER_ALLOWED_GIT_SCHEMES")
    if env_var_value is not None:
        return {scheme.strip() for scheme in env_var_value.split(",") if scheme.strip()}
    return default_schemes


allowed_git_schemes = get_allowed_git_schemes()


MAX_PROJECT_TYPES = 32
MAX_PROJECT_TYPE_LENGTH = 64
DEFAULT_MAX_BOM_FILE_SIZE = 100 * 1024 * 1024

UPLOAD_SIZE_LIMIT_MESSAGE = "BOM file exceeds the configured size limit."
PATH_NOT_ALLOWED_MESSAGE = "Path not allowed"
PATH_NOT_FOUND_MESSAGE = "path must be an existing directory or BOM file."
CROSS_SITE_MESSAGE = "Cross-site requests are not allowed."
UNTRUSTED_HOST_HEADER_MESSAGE = (
    "Host header not allowed. Set DEPSCAN_SERVER_TRUSTED_HOST_NAMES to reach the "
    "server by this name, or set DEPSCAN_SERVER_API_KEY."
)
QUERY_SCAN_NEEDS_JSON_MESSAGE = (
    "Send path and url in a JSON body, or set DEPSCAN_SERVER_API_KEY, when the server "
    "is not reached through localhost or a loopback address."
)
PATH_NOT_STRING_MESSAGE = "path and url must be strings."
# A value that cdxgen would read as an option, a URL, a package URL or an scp-style
# git address rather than a file system path. One letter before ":" is a drive.
NON_PATH_RE = re.compile(r"^(?:-|[A-Za-z][A-Za-z0-9+.-]+:|git@)")
WINDOWS_RESERVED_NAMES = frozenset(
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
    + [f"{prefix}{n}" for prefix in ("COM", "LPT") for n in "123456789\u00b9\u00b2\u00b3"]
)
SERVER_TEMP_DIR_PREFIX = "depscan-server-"


def _is_truthy(value):
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in ("true", "1", "yes", "on")


def _is_local_host(host: str | None) -> bool:
    if not host:
        return False
    if host in (
        "127.0.0.1",
        "localhost",
        "0000:0000:0000:0000:0000:0000:0000:0001",
        "0:0:0:0:0:0:0:1",
        "::1",
    ):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_string_collection(value) -> bool:
    return isinstance(value, (list, tuple, set)) and all(isinstance(item, str) for item in value)


def _allowlist(key: str) -> list[str] | None:
    """The configured allowlist ``key``, or None when none is configured.

    A value that is not a list, tuple or set of strings allows nothing. A
    string would otherwise be read one character at a time, and the path "/"
    allows every file.
    """
    value = app.config.get(key)
    if value is None or value == "":
        return None
    return list(value) if _is_string_collection(value) else []


def _configure_allowlist(key: str, cli_value, logger=None) -> None:
    """Store the allowlist ``key`` as a list of strings.

    The command line value wins over DEPSCAN_SERVER_``key``. A string, which
    the environment and depscan.toml can supply, is split at commas, and an
    empty string means no allowlist. Paths are resolved.
    """
    value = cli_value or app.config.get(key)
    if value is None or value == "":
        app.config.pop(key, None)
        return
    if isinstance(value, str):
        value = [item.strip() for item in value.split(",")]
    if not _is_string_collection(value):
        if logger:
            logger.error(
                "DEPSCAN_SERVER_%s is not a comma-separated list, so every request it "
                "restricts is refused.",
                key,
            )
        value = []
    if key == "ALLOWED_PATHS":
        app.config[key] = [os.path.realpath(item) for item in value if item]
    else:
        app.config[key] = [item.strip() for item in value if item.strip()]


def _is_allowed_scan_path(path: str, allowed_paths: list[str]) -> bool:
    try:
        real_path = os.path.realpath(path)
    except (OSError, ValueError):
        return False
    for allowed_path in allowed_paths:
        try:
            real_allowed_path = os.path.realpath(allowed_path)
            if os.path.commonpath((real_path, real_allowed_path)) == real_allowed_path:
                return True
        except (OSError, ValueError):
            continue
    return False


def _is_path_within(path: str, parent_dir: str) -> bool:
    """
    Check whether ``path`` resolves to a location inside ``parent_dir``.

    Both operands are fully resolved first so symlinks and relative segments
    cannot be used to escape the parent directory.
    """
    try:
        real_path = os.path.realpath(path)
        real_parent = os.path.realpath(parent_dir)
    except (OSError, ValueError):
        return False
    try:
        return os.path.commonpath((real_path, real_parent)) == real_parent
    except (OSError, ValueError):
        return False


def _revalidate_scan_path(path: str | None) -> bool:
    """
    Re-check a scan path against the configured allowlist at the point of use.

    ``enforce_allowlists`` validates the requested path before the request is
    dispatched, but the path is consumed later, once BOM generation is under
    way. Re-resolving it immediately before every filesystem access keeps a
    symlink that appears inside an allowed directory after the initial check
    from redirecting the scan outside the allowlist.
    """
    allowed_paths = _allowlist("ALLOWED_PATHS")
    if allowed_paths is None or not path:
        return True
    return _is_allowed_scan_path(path, allowed_paths)


def _get_server_temp_dir() -> str:
    """
    Return the private directory used for this server's temporary BOM files.

    The directory is created once per process with ``0o700`` permissions so
    uploaded and generated BOMs are not exposed to other users or to sibling
    containers that happen to share the system temporary directory. It is
    removed when the process exits.
    """
    temp_dir = app.config.get("SERVER_TEMP_DIR")
    if temp_dir and os.path.isdir(temp_dir):
        return temp_dir
    temp_dir = tempfile.mkdtemp(
        prefix=SERVER_TEMP_DIR_PREFIX, dir=os.getenv("DEPSCAN_TEMP_DIR") or None
    )
    os.chmod(temp_dir, 0o700)
    atexit.register(shutil.rmtree, temp_dir, ignore_errors=True)
    app.config["SERVER_TEMP_DIR"] = temp_dir
    return temp_dir


def _get_config_int(config, *keys: str, default: int, logger=None) -> int:
    for key in keys:
        value = config.get(key)
        if value in (None, ""):
            continue
        try:
            return int(value)
        except (TypeError, ValueError):
            if logger:
                logger.warning("Ignoring invalid integer config for %s: %r", key, value)
    return default


#: The well-known NAT64 prefix (RFC 6052). The last 32 bits are an IPv4 address.
NAT64_NETWORK = ipaddress.ip_network("64:ff9b::/96")


def _embedded_ipv4(address) -> ipaddress.IPv4Address | None:
    """The IPv4 address an IPv6 address leads to: IPv4-mapped, NAT64 or 6to4."""
    if not isinstance(address, ipaddress.IPv6Address):
        return None
    if address in NAT64_NETWORK:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return address.ipv4_mapped or address.sixtofour


def _is_private_or_local_ip(ip_text: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_text)
    embedded = _embedded_ipv4(ip_obj)
    # ``is_global`` is false for the shared range 100.64.0.0/10, which
    # ``is_private`` does not cover.
    return any(
        not address.is_global
        or address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        for address in (ip_obj, embedded)
        if address is not None
    )


def _is_private_target(hostname: str | None) -> bool:
    if not hostname:
        return True
    host = hostname.strip("[]")
    try:
        return _is_private_or_local_ip(host)
    except ValueError:
        pass
    try:
        addr_info = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return True
    # The first sockaddr element is documented (and typed in getaddrinfo's
    # docstring) as the resolved address string; typeshed widens it to
    # int | str across the various family-specific overloads.
    resolved_ips = {cast(str, entry[4][0]) for entry in addr_info if entry[4]}
    return not resolved_ips or any(_is_private_or_local_ip(ip_text) for ip_text in resolved_ips)


def _validate_remote_url(url: str, allowed_schemes: set[str], allow_private_urls: bool):
    parsed = urlparse(url)
    if not parsed.scheme or parsed.scheme not in allowed_schemes:
        return False, "URL scheme is not allowed."
    if not parsed.hostname:
        return False, "URL host is required."
    # Credentials embedded in a scan URL would be handed to the BOM generator
    # and, on a redirect, to whichever host it ends up talking to.
    if parsed.username or parsed.password:
        return False, "URL must not contain embedded credentials."
    if not allow_private_urls and _is_private_target(parsed.hostname):
        return False, "URL host resolves to a private, loopback, or otherwise restricted address."
    return True, ""


def _parse_project_types(project_type_value: str) -> list[str]:
    project_types = []
    for project_type in (item.strip() for item in project_type_value.split(",")):
        if not project_type:
            continue
        if len(project_type) > MAX_PROJECT_TYPE_LENGTH:
            raise ValueError("project type is too long")
        if not all(ch.isalnum() or ch in ("-", "_", ".", "+") for ch in project_type):
            raise ValueError("project type contains unsupported characters")
        # Each type follows "-t" on the cdxgen command line, so a value such as
        # "--server" would become an option of its own.
        if not project_type[0].isalnum():
            raise ValueError("project type must start with a letter or digit")
        project_types.append(project_type)
        if len(project_types) > MAX_PROJECT_TYPES:
            raise ValueError("too many project types were supplied")
    if not project_types:
        raise ValueError("project type is required")
    return project_types


def _load_bom_data(bom_file_path: str, max_bytes: int):
    try:
        if max_bytes and os.path.getsize(bom_file_path) > max_bytes:
            return None, UPLOAD_SIZE_LIMIT_MESSAGE
        with open(bom_file_path, encoding="utf-8") as bom_fp:
            bom_data = json.load(bom_fp)
    except (FileNotFoundError, OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, "Unable to read the BOM file."
    if not isinstance(bom_data, dict) or bom_data.get("bomFormat") != "CycloneDX":
        return None, "Uploaded file is not a valid CycloneDX BOM."
    return bom_data, ""


def _read_upload_with_limit(upload, max_bytes: int):
    declared_size = getattr(upload, "content_length", None)
    if declared_size not in (None, ""):
        with contextlib.suppress(TypeError, ValueError):
            if max_bytes and int(declared_size) > max_bytes:
                return None, UPLOAD_SIZE_LIMIT_MESSAGE

    stream = getattr(upload, "stream", None) or upload
    reader = getattr(stream, "read", None)
    if not callable(reader):
        return None, "Unable to read uploaded file."

    if not max_bytes:
        return reader(), ""

    max_bytes = int(max_bytes)
    bytes_remaining = max_bytes + 1
    chunks = []
    while bytes_remaining > 0:
        chunk = reader(min(65536, bytes_remaining))
        if not chunk:
            break
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8")
        elif not isinstance(chunk, bytes):
            chunk = bytes(chunk)
        chunks.append(chunk)
        bytes_remaining -= len(chunk)
    upload_content = b"".join(chunks)
    if len(upload_content) > max_bytes:
        return None, UPLOAD_SIZE_LIMIT_MESSAGE
    return upload_content, ""


def _is_cross_site_request(headers) -> bool:
    """Tell whether a browser sent this request on behalf of another site.

    A web page can make the operator's browser send GET requests and simple
    POST requests to the server, so a page on any site could start scans on a
    loopback server that has no API key. Browsers mark such requests with
    ``Sec-Fetch-Site`` and, for POST and CORS requests, with ``Origin``.
    ``same-site`` is refused as well, because every port on ``localhost`` is
    the same site. curl, CI jobs and other API clients send neither header and
    are not affected.
    """
    fetch_site = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    if fetch_site:
        # The browser computes this header itself, so when it is present it
        # decides. A reverse proxy that rewrites Host would otherwise make
        # same-origin requests fail the Origin comparison below.
        return fetch_site in ("cross-site", "same-site")
    # Browsers send Sec-Fetch-* only to localhost, loopback and HTTPS
    # addresses; for the rest, Origin is all there is.
    origin = headers.get("Origin")
    if origin is None:
        return False
    origin = origin.strip()
    # Sandboxed frames and file:// pages send the literal "null".
    if not origin or origin.lower() == "null":
        return True
    try:
        origin_netloc = urlsplit(origin).netloc.lower()
    except ValueError:
        return True
    return origin_netloc != (headers.get("Host") or "").strip().lower()


def _trusted_host_names() -> set[str]:
    """Host names from DEPSCAN_SERVER_TRUSTED_HOST_NAMES (a list or comma-separated)."""
    value = app.config.get("TRUSTED_HOST_NAMES")
    if not value:
        return set()
    items = value if isinstance(value, (list, tuple, set)) else str(value).split(",")
    return {str(item).strip().rstrip(".").lower() for item in items if str(item).strip()}


def _host_header_name(host_header: str) -> str | None:
    """Return the lower-case host name from a Host header, without port or trailing dot."""
    try:
        hostname = urlsplit(f"//{host_header.strip()}").hostname
    except ValueError:
        return None
    return hostname.rstrip(".").lower() if hostname else None


def _is_loopback_host_name(hostname: str) -> bool:
    if hostname == "localhost" or hostname.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_loopback


def _is_loopback_host_header(host_header: str | None) -> bool:
    """Tell whether the request was addressed to localhost or a loopback address.

    Browsers send ``Sec-Fetch-Site`` to such addresses, so the cross-site
    check covers them. Requests without a Host header come from HTTP/1.0
    clients, not browsers.
    """
    if not host_header:
        return True
    hostname = _host_header_name(host_header)
    return bool(hostname) and _is_loopback_host_name(hostname)


def _is_trusted_host_header(host_header: str | None, trusted_names: set[str]) -> bool:
    """Tell whether the Host header names this server rather than a rebound domain.

    In a DNS rebinding attack, a page on a domain the attacker controls points
    that domain at 127.0.0.1, so the browser treats requests to the server as
    same-origin and lets the page read the responses. The Host header still
    carries the attacker's domain. ``localhost``, ``*.localhost`` and IP
    literals cannot be rebound, so they are always accepted; any other name
    must be listed in DEPSCAN_SERVER_TRUSTED_HOST_NAMES.
    """
    if not host_header:
        # Browsers always send Host; only HTTP/1.0 clients leave it out.
        return True
    hostname = _host_header_name(host_header)
    if not hostname:
        return False
    if hostname == "localhost" or hostname.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass
    return hostname in trusted_names


def _is_windows_remote_or_device_path(path: str) -> bool:
    """Tell whether a Windows path names a network share or a device.

    Checking whether ``\\\\host\\share`` exists makes Windows connect to that
    host over SMB and offer the server account's credentials. Device names
    such as ``CON`` or ``\\\\.\\pipe\\x`` are not files and can block reads.
    """
    # UNC shares, \\?\ and \\.\ device paths, and the NT \??\ prefix, in any
    # mix of slashes.
    if re.match(r"^[\\/]([\\/]|\?\?[\\/])", path):
        return True
    for part in re.split(r"[\\/]", path):
        stem = part.split(".", 1)[0].split(":", 1)[0].rstrip(" ").upper()
        if stem in WINDOWS_RESERVED_NAMES:
            return True
    return False


def _get_request_api_key() -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header.removeprefix("Bearer ").strip()
    return request.headers.get("X-API-Key")


@app.get("/")
async def index():
    """
    :return: An empty dictionary
    """
    return {}


@app.before_request
async def enforce_allowlists():
    logger_instance = app.config.get("LOGGER_INSTANCE")
    configured_api_key = app.config.get("API_KEY")
    if _is_cross_site_request(request.headers):
        if logger_instance:
            logger_instance.warning(
                "Blocked cross-site request (Origin %r, Sec-Fetch-Site %r).",
                request.headers.get("Origin"),
                request.headers.get("Sec-Fetch-Site"),
            )
        return {"error": "true", "message": CROSS_SITE_MESSAGE}, 403
    # An API key already stops a rebound page, which cannot know the key.
    if not configured_api_key and not _is_trusted_host_header(
        request.headers.get("Host"), _trusted_host_names()
    ):
        if logger_instance:
            logger_instance.warning(
                "Blocked request for untrusted Host header %r.", request.headers.get("Host")
            )
        return {"error": "true", "message": UNTRUSTED_HOST_HEADER_MESSAGE}, 403
    if configured_api_key:
        request_api_key = _get_request_api_key()
        if not request_api_key or not compare_digest(str(configured_api_key), request_api_key):
            if logger_instance:
                logger_instance.warning("Blocked request with missing or invalid API key.")
            return {"error": "true", "message": "Authentication required"}, 401
    is_testing = bool(os.getenv("PYTEST_CURRENT_TEST"))
    if is_testing:
        client_host = request.headers.get("X-Test-Remote-Addr")
    else:
        client_host = request.remote_addr
    allowed_hosts = _allowlist("ALLOWED_HOSTS")
    if allowed_hosts is not None:
        if not client_host or client_host not in allowed_hosts:
            if logger_instance:
                logger_instance.warning(f"Blocked request from unauthorized host: {client_host}")
            return {"error": "true", "message": "Host not allowed"}, 403
    if request.path == "/scan":
        # A browser can put path or url in the query string of a cross-site GET
        # or simple POST. Browsers send Sec-Fetch-Site only to loopback and
        # HTTPS addresses, so elsewhere the cross-site check above cannot see
        # such a request, while a JSON body needs a CORS preflight that this
        # server never grants.
        if (
            not configured_api_key
            and (request.args.get("path") or request.args.get("url"))
            and not _is_loopback_host_header(request.headers.get("Host"))
        ):
            return {"error": "true", "message": QUERY_SCAN_NEEDS_JSON_MESSAGE}, 403
        path = request.args.get("path") or None
        if path is None and request.method == "POST":
            json_data = await request.get_json(silent=True)
            if isinstance(json_data, dict) and json_data.get("path"):
                path = json_data["path"]
        if path is not None and not isinstance(path, str):
            return {"error": "true", "message": PATH_NOT_STRING_MESSAGE}, 400
        # Checked before any file system access, including the allowlist below.
        if path and sys.platform == "win32" and _is_windows_remote_or_device_path(path):
            return {"error": "true", "message": PATH_NOT_ALLOWED_MESSAGE}, 403
        allowed_paths = _allowlist("ALLOWED_PATHS")
        if allowed_paths is not None:
            if path:
                if not _is_allowed_scan_path(path, allowed_paths):
                    if logger_instance:
                        logger_instance.warning(f"Blocked request for path: {path}")
                    return {"error": "true", "message": PATH_NOT_ALLOWED_MESSAGE}, 403


@app.after_request
async def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    if request.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.route("/scan", methods=["GET", "POST"])
async def run_scan():
    """
    :return: A JSON response containing the SBOM file path and a list of
    vulnerabilities found in the scanned packages
    """
    logger_instance = app.config.get("LOGGER_INSTANCE")
    q = request.args
    params = await request.get_json(silent=True)
    if not isinstance(params, dict):
        params = {}
    uploaded_bom_file = await request.files
    create_bom = app.config.get("create_bom")
    scan_bom = app.config.get("scan_bom")
    allow_private_urls = _is_truthy(app.config.get("ALLOW_PRIVATE_URLS"))
    max_bom_file_size = _get_config_int(
        app.config,
        "MAX_BOM_FILE_SIZE",
        "MAX_CONTENT_LENGTH",
        default=DEFAULT_MAX_BOM_FILE_SIZE,
        logger=logger_instance,
    )
    url = None
    path = None
    multi_project = None
    project_type = None
    profile = "generic"
    deep = False
    suggest_mode = _is_truthy(q.get("suggest"))
    fuzzy_search = _is_truthy(q.get("fuzzy_search"))
    temp_paths = []
    path_is_caller_supplied = True
    if q.get("url"):
        url = q.get("url")
    if q.get("path"):
        path = q.get("path")
    if q.get("multiProject"):
        multi_project = _is_truthy(q.get("multiProject"))
    if q.get("deep"):
        deep = _is_truthy(q.get("deep"))
    if q.get("type"):
        project_type = q.get("type")
    if q.get("profile"):
        profile = q.get("profile")
    if not url and params.get("url"):
        url = params.get("url")
    if not path and params.get("path"):
        path = params.get("path")
    if multi_project is None and params.get("multiProject") is not None:
        multi_project = _is_truthy(params.get("multiProject"))
    if not deep and params.get("deep") is not None:
        deep = _is_truthy(params.get("deep"))
    if not project_type and params.get("type"):
        project_type = params.get("type")
    if params.get("profile"):
        profile = params.get("profile")

    if (path is not None and not isinstance(path, str)) or (
        url is not None and not isinstance(url, str)
    ):
        return {"error": "true", "message": PATH_NOT_STRING_MESSAGE}, 400
    if project_type is not None and not isinstance(project_type, str):
        return {"error": "true", "message": "project type must be a string."}, 400
    if not path and not url and (uploaded_bom_file.get("file", None) is None):
        return {
            "error": "true",
            "message": "path or url or a bom file upload is required",
        }, 400
    if not project_type:
        return {"error": "true", "message": "project type is required"}, 400
    try:
        project_type_list = _parse_project_types(project_type)
    except ValueError as exc:
        return {"error": "true", "message": str(exc)}, 400
    # The profile is forwarded to cdxgen as a command line argument, so only
    # the documented values are accepted here.
    if profile not in SUPPORTED_BOM_PROFILES:
        return {
            "error": "true",
            "message": f"profile must be one of {', '.join(SUPPORTED_BOM_PROFILES)}.",
        }, 400
    cdxgen_server = app.config.get("CDXGEN_SERVER_URL")
    bom_file_path = None
    bom_is_caller_file = False
    if uploaded_bom_file.get("file", None) is not None:
        bom_file = uploaded_bom_file["file"]
        bom_file_suffix = str(bom_file.filename).rsplit(".", maxsplit=1)[-1]
        if bom_file_suffix not in ("json", "cdx", "bom"):
            return (
                {
                    "error": "true",
                    "message": "The uploaded file must be a valid JSON.",
                },
                400,
                {"Content-Type": "application/json"},
            )
        bom_file_content_raw, bom_read_error = _read_upload_with_limit(bom_file, max_bom_file_size)
        if bom_read_error:
            return (
                {
                    "error": "true",
                    "message": bom_read_error,
                },
                400,
                {"Content-Type": "application/json"},
            )
        if isinstance(bom_file_content_raw, bytes):
            try:
                bom_file_content = bom_file_content_raw.decode("utf-8")
            except UnicodeDecodeError:
                return (
                    {
                        "error": "true",
                        "message": "The uploaded file must be valid UTF-8 JSON.",
                    },
                    400,
                    {"Content-Type": "application/json"},
                )
        else:
            bom_file_content = str(bom_file_content_raw)
        try:
            bom_data = json.loads(bom_file_content)
            if not isinstance(bom_data, dict) or bom_data.get("bomFormat") != "CycloneDX":
                return {
                    "error": "true",
                    "message": "Uploaded file is not a valid CycloneDX BOM.",
                }, 400
        except (json.JSONDecodeError, KeyError):
            return (
                {
                    "error": "true",
                    "message": "The uploaded file must be a valid JSON.",
                },
                400,
                {"Content-Type": "application/json"},
            )
        if logger_instance:
            logger_instance.debug("Processing uploaded file")
        tmp_bom_file = tempfile.NamedTemporaryFile(
            delete=False,
            suffix=f".bom.{bom_file_suffix}",
            dir=_get_server_temp_dir(),
        )
        path = tmp_bom_file.name
        # The uploaded BOM now lives in the server's own temporary directory,
        # so it is no longer a caller supplied path for allowlist purposes.
        path_is_caller_supplied = False
        tmp_bom_file.close()
        temp_paths.append(path)
        file_write(path, bom_file_content)
    if url:
        is_valid_url, validation_message = _validate_remote_url(
            url, allowed_git_schemes, allow_private_urls
        )
        if not is_valid_url:
            return {"error": "true", "message": validation_message}, 400
    # Without a cdxgen server, a caller-supplied path is scanned locally, so it
    # must name an existing directory or BOM file. Any other value would reach
    # the local cdxgen as its source argument, where cdxgen could read it as a
    # git URL or package URL that the url checks above never saw.
    if path and path_is_caller_supplied:
        if NON_PATH_RE.match(path):
            return {"error": "true", "message": PATH_NOT_FOUND_MESSAGE}, 400
        if os.path.exists(path):
            # Windows resolves ".." in the text before touching the disk, so
            # "x:y/../../file" exists even though "x:y" does not. Only the
            # resolved path is passed on.
            path = os.path.realpath(path)
        elif not cdxgen_server:
            return {"error": "true", "message": PATH_NOT_FOUND_MESSAGE}, 400
    # Path points to a project directory
    # Bug# 233. Path could be a url
    try:
        if path_is_caller_supplied and not _revalidate_scan_path(path):
            if logger_instance:
                logger_instance.warning("Blocked request for path: %s", path)
            return {"error": "true", "message": PATH_NOT_ALLOWED_MESSAGE}, 403
        if url or (path and os.path.isdir(path)):
            if url and not path and not cdxgen_server:
                return (
                    {
                        "error": "true",
                        "message": "cdxgen server is required to generate SBOM for url.",
                    },
                    400,
                    {"Content-Type": "application/json"},
                )
            # The generator writes reports beside the BOM, so each request
            # gets a directory of its own, which is removed as a whole.
            request_dir = tempfile.mkdtemp(prefix="depscan-bom-", dir=_get_server_temp_dir())
            temp_paths.append(request_dir)
            with tempfile.NamedTemporaryFile(
                delete=False, suffix=".bom.json", dir=request_dir
            ) as bfp:
                operator_settings = {}
                if app.config.get("internal_packages") is not None:
                    operator_settings["internal_packages"] = app.config["internal_packages"]
                if create_bom:
                    try:
                        bom_status = create_bom(
                            bfp.name,
                            path,
                            {
                                "url": url,
                                "path": path,
                                "project_type": project_type_list,
                                "multiProject": multi_project,
                                "cdxgen_server": cdxgen_server,
                                "profile": profile,
                                "deep": deep,
                                "allowed_paths": _allowlist("ALLOWED_PATHS"),
                                **operator_settings,
                            },
                        )
                    except Exception as exc:  # noqa: BLE001 - the request fails, not the server
                        if logger_instance:
                            logger_instance.warning(
                                "BOM generation failed for %s %s: %s", url, path, exc
                            )
                        return (
                            {
                                "error": "true",
                                "message": "Unable to generate SBOM. Check the server logs.",
                            },
                            500,
                            {"Content-Type": "application/json"},
                        )
                    # Use the path the generator says it wrote. The temp file
                    # above always exists, so `os.path.exists` proves nothing
                    # here and only the returned path is trustworthy.
                    if bom_status.success and bom_status.primary:
                        # Generators are expected to write inside the temporary
                        # directory created for this request. Refusing anything
                        # else keeps the response from returning the contents of
                        # an unrelated file.
                        if not _is_path_within(bom_status.primary, request_dir):
                            if logger_instance:
                                logger_instance.warning(
                                    "Discarding BOM written outside the server temporary "
                                    "directory: %s",
                                    bom_status.primary,
                                )
                            return (
                                {
                                    "error": "true",
                                    "message": "Generated BOM was written to an unexpected location.",
                                },
                                500,
                                {"Content-Type": "application/json"},
                            )
                        if logger_instance:
                            logger_instance.debug(
                                "BOM file was generated successfully at %s", bom_status.primary
                            )
                        bom_file_path = bom_status.primary
                    elif logger_instance:
                        logger_instance.debug("Problem generating the SBOM for %s %s", url, path)
        # Path points to a SBOM file
        elif path and os.path.exists(path):
            bom_file_path = path
            # An uploaded BOM was staged in the server's temporary directory.
            bom_is_caller_file = path_is_caller_supplied
        # Direct purl-based lookups are not supported yet.
        if bom_file_path is not None:
            # Final check before the BOM is opened and its contents returned.
            # A generated BOM lives in the server's temporary directory, which
            # was checked above; only a BOM file named by the caller is
            # rechecked against the allowlist.
            if bom_is_caller_file and not _revalidate_scan_path(bom_file_path):
                if logger_instance:
                    logger_instance.warning("Blocked request for path: %s", bom_file_path)
                return {"error": "true", "message": PATH_NOT_ALLOWED_MESSAGE}, 403
            bom_data, bom_error = _load_bom_data(bom_file_path, max_bom_file_size)
            if not bom_data:
                return (
                    {"error": "true", "message": bom_error},
                    400,
                    {"Content-Type": "application/json"},
                )
            if scan_bom is None:
                # Without a scanner the server cannot look anything up, and a
                # BOM returned without vulnerabilities would look clean.
                if logger_instance:
                    logger_instance.error("The server was started without a BOM scanner.")
                return (
                    {
                        "error": "true",
                        "message": "The server cannot scan BOM files. Check the server logs.",
                    },
                    500,
                    {"Content-Type": "application/json"},
                )
            # The scan runs through the injected callable. Its reports go
            # under the server's temporary directory and are cleaned up
            # with the request's other temporary files. A scan that stops
            # early raises, and a failed request must not come back
            # looking like a BOM with no vulnerabilities.
            scan_reports_dir = tempfile.mkdtemp(prefix="depscan-scan-", dir=_get_server_temp_dir())
            temp_paths.append(scan_reports_dir)
            if logger_instance:
                logger_instance.debug("Scanning %s", bom_file_path)
            try:
                vulnerabilities = scan_bom(
                    bom_file_path,
                    scan_reports_dir,
                    project_type,
                    suggest_mode=suggest_mode,
                    fuzzy_search=fuzzy_search,
                )
            except Exception as exc:  # noqa: BLE001 - the request fails, not the server
                if logger_instance:
                    logger_instance.warning("Scan failed for %s: %s", bom_file_path, exc)
                return (
                    {
                        "error": "true",
                        "message": "Unable to scan the BOM file. Check the server logs.",
                    },
                    500,
                    {"Content-Type": "application/json"},
                )
            if vulnerabilities:
                bom_data["vulnerabilities"] = vulnerabilities
            return json.dumps(bom_data), 200, {"Content-Type": "application/json"}
        return (
            {
                "error": "true",
                "message": "Unable to generate SBOM. Check your input path or url.",
            },
            500,
            {"Content-Type": "application/json"},
        )
    finally:
        cleanup_temp(*temp_paths)


def cleanup_temp(*temp_files):
    for temp_file in temp_files:
        if not temp_file:
            continue
        candidate = getattr(temp_file, "name", temp_file)
        if not candidate:
            continue
        with contextlib.suppress(FileNotFoundError, OSError, TypeError):
            if os.path.isdir(candidate):
                # A request's directories hold everything written for it.
                shutil.rmtree(candidate, ignore_errors=True)
            else:
                os.remove(candidate)


def run_server(options: ServerOptions):
    app.config["CDXGEN_SERVER_URL"] = options.cdxgen_server
    app.config["LOGGER_INSTANCE"] = options.logger
    # from_prefixed_env decodes values as JSON, which turns a key such as 12345
    # or 1e5 into a number and 0 into no key at all.
    app.config["API_KEY"] = os.getenv("DEPSCAN_SERVER_API_KEY") or app.config.get("API_KEY")
    app.config.setdefault("ALLOW_PRIVATE_URLS", os.getenv("DEPSCAN_SERVER_ALLOW_PRIVATE_URLS"))
    app.config.setdefault("TRUSTED_HOST_NAMES", os.getenv("DEPSCAN_SERVER_TRUSTED_HOST_NAMES"))
    app.config.setdefault(
        "ALLOW_UNAUTHENTICATED_BIND",
        os.getenv("DEPSCAN_SERVER_ALLOW_UNAUTHENTICATED_BIND"),
    )
    _configure_allowlist("ALLOWED_HOSTS", options.allowed_hosts, options.logger)
    _configure_allowlist("ALLOWED_PATHS", options.allowed_paths, options.logger)
    if options.max_content_length:
        app.config["MAX_CONTENT_LENGTH"] = options.max_content_length
    else:
        # Quart has a default of its own (16 MiB), which stands only when the
        # environment asks for that number.
        current = app.config.get("MAX_CONTENT_LENGTH")
        if not isinstance(current, int) or (
            current == Quart.default_config["MAX_CONTENT_LENGTH"]
            and not os.getenv("DEPSCAN_SERVER_MAX_CONTENT_LENGTH")
        ):
            app.config["MAX_CONTENT_LENGTH"] = DEFAULT_MAX_BOM_FILE_SIZE
    # Dirty hack to get access to the create_bom function
    # Always assigned: from_prefixed_env lets DEPSCAN_SERVER_* variables put
    # strings into the configuration.
    app.config["internal_packages"] = options.internal_packages
    if options.create_bom:
        app.config["create_bom"] = options.create_bom
    if options.scan_bom:
        app.config["scan_bom"] = options.scan_bom
    if options.custom_data_directory:
        if options.logger:
            options.logger.info(
                f"Loading custom vulnerability data from {options.custom_data_directory}"
            )
        search.load_custom_data(options.custom_data_directory)
    logger = options.logger
    if logger:
        logger.info(f"dep-scan server running on {options.server_host}:{options.server_port}")
    if not _is_local_host(options.server_host) and not app.config.get("API_KEY"):
        if not _is_truthy(app.config.get("ALLOW_UNAUTHENTICATED_BIND")):
            if logger:
                logger.error(
                    "Refusing to bind dep-scan server to a non-local host without DEPSCAN_SERVER_API_KEY or DEPSCAN_SERVER_ALLOW_UNAUTHENTICATED_BIND=true."
                )
            return False
        if logger:
            logger.warning("Server listening on non-local host without built-in authentication.")
    app.run(
        host=options.server_host,
        port=options.server_port,
        debug=options.debug,
        use_reloader=False,
        ca_certs=options.ca_certs,
        certfile=options.certfile,
        keyfile=options.keyfile,
    )
