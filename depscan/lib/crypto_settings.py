"""The ``[crypto]`` table of depscan.toml: project context for the
post-quantum migration view.

The table records facts a scan cannot read from code: how long the
protected data must stay secret, the impact level of the system, who
owns it, whether it is internet-facing, and what cannot be upgraded.
It lands unflattened on the ``crypto`` dest the way ``[tools]`` lands on
``tools`` (:mod:`depscan.lib.tomlparse`), and this module validates it
the way :mod:`xbom_lib.tool_settings` validates ``[tools]``: an unknown
key is refused with the valid keys named, before a scan starts.
"""

from typing import Any, Dict, List, Mapping, Optional, Tuple

from analysis_lib.purls import comparable_purl

#: The keys the ``[crypto]`` table carries.
CRYPTO_KEYS = (
    "data_lifetime_years",
    "impact",
    "owner",
    "internet_facing",
    "non_upgradable",
)

#: The impact levels the table accepts, from the guidance the ranking reads.
IMPACTS = ("low", "moderate", "high")

#: The keys one ``non_upgradable`` entry carries: exactly one subject
#: (a purl, an image or a path) and the reason it cannot be upgraded.
NON_UPGRADABLE_SUBJECTS = ("purl", "image", "path")
NON_UPGRADABLE_KEYS = NON_UPGRADABLE_SUBJECTS + ("reason",)


class CryptoSettingsError(ValueError):
    """The ``[crypto]`` table is unusable; the message names the key."""


def validate(value: Any) -> Dict[str, Any]:
    """Check a ``[crypto]`` configuration and return it normalized.

    The result carries only the keys the table set, with
    ``non_upgradable`` as a list of ``{"subject": ..., "kind": ...,
    "reason": ...}`` dictionaries (the subject under its own key name is
    kept too, so a manifest round trip stays readable). An empty or
    missing configuration gives an empty dict.

    :raises CryptoSettingsError: for a configuration that is not a table,
        an unknown key (the message lists the known ones), a value of the
        wrong type or shape, or a ``non_upgradable`` entry with no subject
        or no reason.
    """
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise CryptoSettingsError(
            f"[crypto] must be a table with the keys {', '.join(CRYPTO_KEYS)}; "
            f"got {type(value).__name__}"
        )
    unknown = [key for key in value if key not in CRYPTO_KEYS]
    if unknown:
        raise CryptoSettingsError(
            f"[crypto] has the unknown key {unknown[0]!r}; the keys are {', '.join(CRYPTO_KEYS)}"
        )
    normalized: Dict[str, Any] = {}
    lifetime = value.get("data_lifetime_years")
    if lifetime is not None:
        if isinstance(lifetime, bool) or not isinstance(lifetime, int) or lifetime < 0:
            raise CryptoSettingsError(
                "[crypto] data_lifetime_years must be a non-negative integer number of years"
            )
        normalized["data_lifetime_years"] = lifetime
    impact = value.get("impact")
    if impact is not None:
        if impact not in IMPACTS:
            raise CryptoSettingsError(
                f"[crypto] impact must be one of {', '.join(IMPACTS)}; got {impact!r}"
            )
        normalized["impact"] = impact
    owner = value.get("owner")
    if owner is not None:
        if not isinstance(owner, str) or not owner.strip():
            raise CryptoSettingsError("[crypto] owner must be a non-empty string")
        normalized["owner"] = owner.strip()
    facing = value.get("internet_facing")
    if facing is not None:
        if not isinstance(facing, bool):
            raise CryptoSettingsError("[crypto] internet_facing must be true or false")
        normalized["internet_facing"] = facing
    entries = value.get("non_upgradable")
    if entries is not None:
        normalized["non_upgradable"] = _non_upgradable(entries)
    return normalized


def _raw_entry(entry: Mapping[str, Any]) -> Mapping[str, Any]:
    """An entry as the table spells it. A normalized entry (the shape
    :func:`validate` returns, with ``kind`` and ``subject`` beside the
    subject under its own key) reads back as the table entry it came
    from, so a validated context validates again unchanged."""
    kind = entry.get("kind")
    if (
        "subject" in entry
        and kind in NON_UPGRADABLE_SUBJECTS
        and entry.get(kind) in (None, entry["subject"])
    ):
        return {key: value for key, value in entry.items() if key not in ("kind", "subject")} | {
            kind: entry["subject"]
        }
    return entry


def _non_upgradable(entries: Any) -> List[Dict[str, str]]:
    """One non-upgradable entry checked: exactly one subject and a reason."""
    if not isinstance(entries, (list, tuple)):
        raise CryptoSettingsError(
            "[[crypto.non_upgradable]] entries must be tables with one of "
            f"{', '.join(NON_UPGRADABLE_SUBJECTS)} and a reason"
        )
    checked: List[Dict[str, str]] = []
    for position, entry in enumerate(entries):
        where = f"[[crypto.non_upgradable]] entry {position + 1}"
        if not isinstance(entry, Mapping):
            raise CryptoSettingsError(f"{where} must be a table; got {type(entry).__name__}")
        entry = _raw_entry(entry)
        unknown = [key for key in entry if key not in NON_UPGRADABLE_KEYS]
        if unknown:
            raise CryptoSettingsError(
                f"{where} has the unknown key {unknown[0]!r}; "
                f"the keys are {', '.join(NON_UPGRADABLE_KEYS)}"
            )
        subjects = [key for key in NON_UPGRADABLE_SUBJECTS if entry.get(key) not in (None, "")]
        if len(subjects) != 1:
            raise CryptoSettingsError(
                f"{where} needs exactly one of {', '.join(NON_UPGRADABLE_SUBJECTS)}"
            )
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise CryptoSettingsError(f"{where} needs a reason")
        raw_subject = entry[subjects[0]]
        if not isinstance(raw_subject, str) or not raw_subject.strip():
            raise CryptoSettingsError(f"{where} needs a non-empty string {subjects[0]}")
        subject = raw_subject.strip()
        checked.append(
            {
                "kind": subjects[0],
                subjects[0]: subject,
                "subject": subject,
                "reason": reason.strip(),
            }
        )
    return checked


def settings(options: Any) -> Dict[str, Any]:
    """The validated ``[crypto]`` table of a scan's options: a dict with a
    ``crypto`` key or a namespace carrying one. Missing gives ``{}``."""
    if isinstance(options, Mapping):
        return validate(options.get("crypto"))
    return validate(getattr(options, "crypto", None))


def context_for(options: Any) -> Optional[Dict[str, Any]]:
    """The project context of a scan's options, or None when the table is
    absent or empty, so a reader can say the context was not recorded
    instead of inventing defaults."""
    normalized = settings(options)
    return normalized or None


def _split_version(purl: str) -> Tuple[str, Optional[str]]:
    """A purl as its name part and its version, the version being what
    follows an ``@`` after the last ``/`` (an npm scope's ``@`` is not
    one)."""
    at = purl.rfind("@")
    if at > purl.rfind("/") and at > 0:
        return purl[:at], purl[at + 1 :]
    return purl, None


def purl_listed(wanted: str, listed: str) -> bool:
    """Whether a purl found in a scan is the one a ``non_upgradable``
    entry lists. Both are compared without percent-encoding, qualifiers
    and subpath (cdxgen writes ``?type=jar``), and an entry with no
    version stands for every version of the package."""
    left, right = comparable_purl(wanted), comparable_purl(listed)
    if left == right:
        return True
    listed_name, listed_version = _split_version(right)
    wanted_name, _wanted_version = _split_version(left)
    return listed_version is None and listed_name == wanted_name


def non_upgradable_reason(context: Optional[Dict[str, Any]], subject: str) -> Optional[str]:
    """Why ``subject`` (a purl, an image name or a path) cannot be upgraded
    under the ``[crypto]`` table, or None when it is not listed. A path
    entry also covers the paths under it and the file at its end; a purl
    entry is compared as a package (see :func:`purl_listed`)."""
    if not subject or not context:
        return None
    wanted = subject.replace("\\", "/")
    for entry in context.get("non_upgradable") or []:
        listed = str(entry.get("subject") or "")
        if entry.get("kind") == "path":
            base = listed.replace("\\", "/").rstrip("/")
            if wanted == base or wanted.startswith(base + "/"):
                return str(entry.get("reason") or "")
        elif entry.get("kind") == "purl":
            if wanted.lower().startswith("pkg:") and purl_listed(wanted, listed):
                return str(entry.get("reason") or "")
        elif wanted == listed:
            return str(entry.get("reason") or "")
    return None
