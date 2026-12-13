"""What a CycloneDX service record states, in one vocabulary.

The cdxgen adapter, the exploitability inputs, the crypto reach join and
the service rules all read the same three facts from a service: whether
anyone stated authentication for it, in which direction it is used, and
the text it carries. They share these helpers so a word that reads as
anonymous in one place reads as anonymous in every other.
"""

import re
from typing import Any, Iterable, List, Mapping, Optional

#: The words a producer uses when a route has no authentication, from
#: the route engines (kosi, golem, rusi) and from annotation names such
#: as ``@PermitAll``. A word outside this set that a producer wrote in an
#: authentication field names some authentication that stands.
ANONYMOUS_AUTH_WORDS = frozenset(
    {
        "anonymous",
        "allowanonymous",
        "anon",
        "none",
        "no-auth",
        "no_auth",
        "noauth",
        "unauthenticated",
        "public",
        "exempt",
        "permitall",
        "false",
        "off",
        "disabled",
        "open",
    }
)

#: The MCP transports that accept connections from another machine. A
#: stdio server is driven by whoever launched it.
NETWORK_TRANSPORTS = frozenset(
    {"streamable-http", "sse", "http", "https", "websocket", "ws", "wss"}
)

_WORD_RE = re.compile(r"[a-z0-9_-]+")
_ARGUMENTS_RE = re.compile(r"\([^)]*\)")


def authentication_words(values: Iterable[Any]) -> List[str]:
    """The lower-case words of the authentication values a producer wrote:
    annotation arguments in parentheses are dropped, a leading ``@`` is
    not part of the word, and a value is split on commas and spaces."""
    words: List[str] = []
    for value in values:
        if not isinstance(value, str):
            continue
        text = _ARGUMENTS_RE.sub(" ", value.lower())
        words.extend(_WORD_RE.findall(text))
    return words


def authentication_from_words(values: Iterable[Any]) -> Optional[bool]:
    """The authentication a producer's own words state: ``False`` when any
    word is an anonymous word, ``True`` when words name some other
    authentication, ``None`` when no word was written."""
    words = authentication_words(values)
    if not words:
        return None
    if set(words) & ANONYMOUS_AUTH_WORDS:
        return False
    return True


def parse_openapi_operation_security(value: Any) -> Optional[bool]:
    """The authentication one OpenAPI operation's ``security`` value states.

    The value is the operation's requirement list, as JSON text or as a
    list. An empty list, or a list holding an empty requirement object
    (OpenAPI's way of allowing anonymous access), states that the operation
    needs no authentication. A list of named requirements states that it
    does. Text that is not a requirement list is read as the scheme names
    it lists, with the anonymous words reading as no authentication.
    """
    import json

    parsed: Any = value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
        except ValueError:
            return authentication_from_words([text])
    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list):
        return None
    if not parsed:
        return False
    named = False
    for requirement in parsed:
        if isinstance(requirement, Mapping):
            if not requirement:
                return False
            named = True
        elif isinstance(requirement, str) and requirement.strip():
            named = True
    return True if named else None


def service_direction(attributes: Mapping[str, Any]) -> str:
    """The direction a service record states: ``inbound``, ``outbound``
    or ``unknown``. A record written before the adapter kept the
    direction reads ``unknown``."""
    value = str(attributes.get("direction") or "").strip().lower()
    return value if value in ("inbound", "outbound") else "unknown"


def is_outbound(attributes: Mapping[str, Any]) -> bool:
    """Whether a service record describes a call the application makes
    (or a client configuration) rather than a service it serves."""
    return service_direction(attributes) == "outbound"


# ---------------------------------------------------------------------------
# credentials in text

_SECRET_NAMES = (
    r"(?:access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|token|"
    r"api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|secret|"
    r"password|passwd|pwd|passphrase|credentials?|authorization|signature|sig|"
    r"session[_-]?id|sessionid|auth|key)"
)
_URL_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)[^/\s@?#]*@")
_QUERY_SECRET_RE = re.compile(r"([?&;]" + _SECRET_NAMES + r"=)[^&#\s\"']*", re.IGNORECASE)
_ENV_PAIR_RE = re.compile(
    r"(\b[A-Za-z_][A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIAL|CREDENTIALS|AUTH)"
    r"[A-Za-z0-9_]*=)[^\s,;&\"']+"
)
_FLAG_SECRET_RE = re.compile(
    r"(--?[A-Za-z0-9-]*(?:key|token|secret|password|passwd|credential|auth)[A-Za-z0-9-]*)"
    r"(=|\s+)(?!-)[^\s,;\"']+",
    re.IGNORECASE,
)
_ASSIGNMENT_RE = re.compile(
    r"(\b" + _SECRET_NAMES + r"\s*[=:]\s*)(?!\*\*\*)[^\s,;&\"']+", re.IGNORECASE
)
_BEARER_RE = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE)

REDACTED = "***"


def redact_credentials(value: Any) -> Any:
    """``value`` with credentials taken out of every string at any depth:
    the user information of a URL, the value of a token-like query
    parameter, the value of a ``NAME_KEY=value`` environment pair or a
    ``--token value`` flag, ``password=value`` assignments and bearer
    tokens. The names stay, so a reader sees that a credential was there."""
    if isinstance(value, str):
        text = _URL_USERINFO_RE.sub(r"\1", value)
        text = _QUERY_SECRET_RE.sub(r"\1" + REDACTED, text)
        text = _ENV_PAIR_RE.sub(r"\1" + REDACTED, text)
        text = _BEARER_RE.sub(r"\1 " + REDACTED, text)
        text = _FLAG_SECRET_RE.sub(r"\1\2" + REDACTED, text)
        return _ASSIGNMENT_RE.sub(r"\1" + REDACTED, text)
    if isinstance(value, list):
        return [redact_credentials(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_credentials(item) for key, item in value.items()}
    return value
