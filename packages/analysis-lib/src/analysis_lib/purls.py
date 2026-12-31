"""Package URL identity: the one comparison rule for components.

Components are compared by :func:`comparable_purl` everywhere - reached
keys against ``affects`` refs, evidence records against BOM components,
decision selectors against findings - so one function defines what "the same
package" means. The fingerprint module has its own stricter rule (the
``dsf1`` identity drops the version through packageurl-python); this module
is the comparison the rest of the tool uses.
"""

import re
from typing import Any, Mapping
from urllib.parse import unquote

from packageurl import PackageURL

#: The BOM component property that records the identity derived for a
#: component with no purl of its own, so a reader can follow an ``affects``
#: ref back to the component.
IDENTITY_PROPERTY = "depscan:component:identity"

#: A commit hash, which starts like a version and orders like none.
_COMMIT_HASH_RE = re.compile(r"(?=\d*[a-f])[0-9a-f]{7,64}", re.IGNORECASE)


def is_commit_hash(version: Any) -> bool:
    """Whether a version is a commit hash, which cannot be ordered."""
    return isinstance(version, str) and bool(_COMMIT_HASH_RE.fullmatch(version.strip()))


def is_purl(value: Any) -> bool:
    """Whether ``value`` is a package URL that parses."""
    if not isinstance(value, str) or not value.startswith("pkg:"):
        return False
    try:
        PackageURL.from_string(value)
    except ValueError:
        return False
    return True


def component_identity(component: Mapping[str, Any]) -> str:
    """The package URL a BOM component is known by in findings.

    A component's own ``purl``; failing that its ``bom-ref`` when that is a
    package URL; failing that, for a component the database can be asked
    about by CPE or URL, ``pkg:generic/<name>@<version>`` built from what it
    states (with its ``group`` as the namespace). Empty for any other
    component. Matching, findings, the component rows of the evidence store
    and the VEX product tree all name a component with this one function.
    """
    purl = component.get("purl")
    if isinstance(purl, str) and purl:
        return purl
    ref = component.get("bom-ref")
    if isinstance(ref, str) and is_purl(ref):
        return ref
    searchable = (
        component.get("cpe") or component.get("url") or component.get("externalReferences")
    )
    name = component.get("name")
    if not searchable or not name:
        return ""
    return PackageURL(
        type="generic",
        namespace=str(component.get("group") or "") or None,
        name=str(name),
        version=str(component.get("version") or "") or None,
    ).to_string()


def decoded_purl(purl: str) -> str:
    """A purl without percent-encoding, with the qualifiers and subpath
    kept and a nuget purl lowercased, the case-insensitive ecosystem.

    This is the form that tells a case-different spelling of one package
    (a nuget purl another document of the scan spelled differently) from a
    sibling component whose purl differs in qualifiers: the first pair
    compares equal, the second stays different."""
    plain = unquote(str(purl))
    return plain.lower() if plain[:10].lower() == "pkg:nuget/" else plain


def comparable_purl(purl: str) -> str:
    """A purl without percent-encoding, qualifiers or subpath, so a reached
    key and an ``affects`` ref spelled differently still compare equal.
    NuGet package ids and versions are case-insensitive, so a nuget purl is
    also lowercased. Qualifiers and subpath are cut before the decoding, so
    an encoded ``?`` or ``#`` inside a name or version stays part of it."""
    return decoded_purl(str(purl).split("?", 1)[0].split("#", 1)[0])


#: The name Kotlin Multiplatform gives the JVM variant of a module.
_JVM_VARIANT = "-jvm"


def multiplatform_sibling(purl: str) -> str:
    """The other Maven name of a Kotlin Multiplatform library, without
    qualifiers, or an empty string for another purl type.

    A Multiplatform library is published as a root module (``okio``) and one
    variant for each platform in the same group and version. The code of the
    JVM is in the ``-jvm`` variant (``okio-jvm``). Build files and BOMs name
    either of the two, and so do advisories. The name alone does not say that
    a sibling exists: the caller has to find it in the data it holds."""
    base = comparable_purl(purl)
    if not base.startswith("pkg:maven/"):
        return ""
    head, _, last = base.rpartition("/")
    name, at, version = last.partition("@")
    name = name[: -len(_JVM_VARIANT)] if name.endswith(_JVM_VARIANT) else name + _JVM_VARIANT
    return f"{head}/{name}{at}{version}" if name else ""


def purl_type(ref: str) -> str:
    """The lower-case purl type of ``ref``, or an empty string."""
    head = comparable_purl(ref).split("/", 1)[0]
    return head[4:].lower() if head.lower().startswith("pkg:") else ""
