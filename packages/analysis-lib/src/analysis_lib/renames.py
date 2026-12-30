"""Packages that continue under a new name.

A registry treats a renamed package as two packages, so the old name simply
stops getting versions. Advisories then name a fix for the new name only, and
some name a fix for the old name that was never published. This table lets the
upgrade advice say where a package went.

Matching stays strict by package name and an entry never adds a finding. A
checked replacement also counts as a fix for the focus rules and the
``fixable`` selector. Entries are reviewed by hand and each one links to
a statement by the package's own maintainers; an advisory that lists two
packages is no proof of a rename.
"""

from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from analysis_lib.findings.decisions import _split_purl
from analysis_lib.helpers import version_in_range


@dataclass(frozen=True)
class Rename:
    """A package that continues as another one."""

    #: Comparable purl of the old name, without a version.
    old: str
    #: Comparable purl of the new name, without a version.
    new: str
    #: The first version published under the new name. The old name has no
    #: version at or above it.
    first_version: str
    #: Where the package's maintainers document the rename.
    source: str


RENAMES: Tuple[Rename, ...] = (
    Rename(
        old="pkg:npm/@cyclonedx/cdxgen",
        new="pkg:npm/@cdxgen/cdxgen",
        first_version="13.0.0",
        source="https://github.com/cdxgen/cdxgen/blob/master/MIGRATING-TO-V13.md",
    ),
)

_BY_OLD_NAME: Dict[str, Rename] = {rename.old: rename for rename in RENAMES}


def rename_of(purl: str) -> Optional[Rename]:
    """The rename of the package ``purl`` names, with or without a version,
    or None when the package keeps its name."""
    return _BY_OLD_NAME.get(_split_purl(purl)[0])


def exists_under_name(purl: str, version: str) -> bool:
    """Whether ``version`` can exist under the name ``purl`` gives. False only
    for a renamed package at or above the first version of its new name,
    prereleases of that version included."""
    rename = rename_of(purl)
    if rename is None:
        return True
    release = version.strip().removeprefix("v").split("-", 1)[0]
    try:
        return not version_in_range(rename.first_version, "0", release, purl=rename.old)
    except Exception:  # noqa: BLE001 - a version that cannot be ordered is no upgrade
        return False
