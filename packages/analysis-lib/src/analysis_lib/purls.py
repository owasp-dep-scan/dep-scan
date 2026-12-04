"""Package URL identity: the one comparison rule for components.

Components are compared by :func:`comparable_purl` everywhere - reached
keys against ``affects`` refs, evidence records against BOM components,
decision selectors against findings - so one function defines what "the same
package" means. The fingerprint module has its own stricter rule (the
``dsf1`` identity drops the version through packageurl-python); this module
is the comparison the rest of the tool uses.
"""

from urllib.parse import unquote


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


def purl_type(ref: str) -> str:
    """The lower-case purl type of ``ref``, or an empty string."""
    head = comparable_purl(ref).split("/", 1)[0]
    return head[4:].lower() if head.lower().startswith("pkg:") else ""
