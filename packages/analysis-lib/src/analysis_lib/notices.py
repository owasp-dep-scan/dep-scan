"""Advisories that publishers mark as notices, and what to do about them.

RustSec publishes advisories that are no ordinary vulnerability and says so:
``unmaintained``, ``unsound`` (a memory safety defect) or ``notice``. The
vulnerability database keeps the word, and the analysis writes it into the
``depscan:informational`` property of the component the advisory is about.

A mark changes no severity, grade or priority. Only the advice differs: no fix
is to be expected for a package that nobody maintains, so the way out is to
replace it. dep-scan knows no replacement, except for a renamed package.
"""

from typing import Any, Mapping, Optional

from vdb.lib.affected_packages import informational

from analysis_lib.renames import rename_of

INFORMATIONAL_PROPERTY = "depscan:informational"

UNMAINTAINED = "unmaintained"
#: The insight for each mark.
INSIGHTS = {
    UNMAINTAINED: "No longer maintained",
    "unsound": "Unsound code",
    "notice": "Informational notice",
}

REPLACE_ADVICE = "The package is no longer maintained. Replace it with a maintained alternative."
#: Why no upgrade resolves the finding.
REASON_UNMAINTAINED = "the package is no longer maintained and should be replaced"
#: For a component that another package ships in its own files.
BUNDLED_ADVICE = "The component is no longer maintained. Look for a release that does not ship it."


def notice_of(override_data: Any, purl: str) -> Optional[str]:
    """The mark of a database row for the component ``purl``, or None. A word
    that is not known here is none, so the finding stays a vulnerability."""
    kind = informational(override_data, purl)
    return kind if kind in INSIGHTS else None


def is_unmaintained(entry: Mapping[str, Any]) -> bool:
    """Whether a finding or a VDR entry says that its package is no longer
    maintained. A merged entry must say so for each of its components."""
    by_component = entry.get("component_properties") or {"": entry.get("properties") or []}
    return all(
        any(
            isinstance(prop, Mapping)
            and prop.get("name") == INFORMATIONAL_PROPERTY
            and prop.get("value") == UNMAINTAINED
            for prop in properties or []
        )
        for properties in by_component.values()
    )


def unmaintained_advice(purl: str) -> str:
    """What to do about a package that is no longer maintained and has no
    fixed version."""
    if rename := rename_of(purl):
        new_name = rename.new.split("/", 1)[1]
        return f"The package is no longer maintained under this name. It continues as {new_name}."
    return REPLACE_ADVICE
