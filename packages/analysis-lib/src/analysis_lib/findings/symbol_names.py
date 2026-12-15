"""The one way dep-scan joins function names across producers.

Source analyzers write the name a function has in the source (``parse``),
binary analyzers write the name its symbol has in the object file
(``_parse`` on Mach-O, ``parse.cold`` for a compiler's cold split of it on
ELF, ``_ZN4zlib7inflateEv`` for a C++ or legacy Rust function), and an
advisory writes whatever the maintainers wrote. The join of a
memory-safety finding to a binary's symbols, to an advisory's affected
functions and to a call in the source all read names through
:func:`symbol_matches`, so no two of them disagree about what one name is.

A record's name can carry things the wanted name never has: the one
leading underscore the Mach-O format puts on every symbol, a compiler's
clone suffix, the path of a mangled name. It is therefore the record's side
that is relaxed, never the wanted side: a function ``_helper`` is not the
function ``helper``, but the Mach-O symbol ``__helper`` is ``_helper`` and
the symbol ``_helper`` is ``helper``.

Mangled names are read only in the two forms this module decodes below: an
Itanium ``_Z`` name with plain or nested identifiers (``_ZN4zlib7inflateEv``,
``__ZN...`` on Mach-O, and the legacy Rust scheme which is the same
grammar, whose trailing ``h<16 hex digits>`` hash is dropped). A name in
another scheme (Rust ``_R`` v0, MSVC ``?``) is kept as written and joins
only an identical spelling; the join never guesses through an encoding it
cannot read.
"""

from __future__ import annotations

import re
from typing import Any, FrozenSet, List, Optional

#: The suffixes GCC and LLVM add to a function they split or specialise:
#: ``foo.cold`` and ``foo.part.0`` (partial inlining), ``foo.isra.0``,
#: ``foo.constprop.0`` and ``foo.lto_priv.0`` (interprocedural clones),
#: ``foo.llvm.<hash>`` (ThinLTO promotion), ``foo.localalias`` and the PLT
#: stub ``foo.plt``. Any number of them can follow one another.
_CLONE_SUFFIX_RE = re.compile(
    r"(?:\.(?:cold|hot|unlikely|plt|localalias)"
    r"|\.(?:part|isra|constprop|lto_priv|ltopriv|clone|llvm|localalias|plt)(?:\.\d+)?"
    r"|\.llvm\.\d+)+$"
)

#: The hash legacy Rust mangling ends every path with.
_RUST_HASH_RE = re.compile(r"h[0-9a-f]{16}")

#: Itanium qualifier characters that can follow ``N`` before the name.
_QUALIFIERS = "rVKRO"


def _itanium_parts(name: str) -> Optional[List[str]]:
    """The identifiers of an Itanium or legacy-Rust mangled name, outermost
    first, or None when the name is not one this reads. Template arguments,
    parameter types and anything after the function's own identifier are
    not read: the name of the function is what the join needs."""
    text = name[1:] if name.startswith("__Z") else name
    if not text.startswith("_Z"):
        return None
    i = 2
    size = len(text)
    nested = False
    if i < size and text[i] == "L":
        i += 1
    if i < size and text[i] == "N":
        nested = True
        i += 1
        while i < size and text[i] in _QUALIFIERS:
            i += 1
    parts: List[str] = []
    while i < size:
        char = text[i]
        if char.isdigit():
            j = i
            while j < size and text[j].isdigit():
                j += 1
            length = int(text[i:j])
            if length <= 0 or j + length > size:
                return None
            parts.append(text[j : j + length])
            i = j + length
            if not nested:
                break
        elif text.startswith("St", i):
            parts.append("std")
            i += 2
            if not nested and i < size and not text[i].isdigit():
                return None
        elif char == "S":
            end = text.find("_", i)
            if end < 0:
                return None
            i = end + 1
        else:
            break
    if parts and _RUST_HASH_RE.fullmatch(parts[-1]):
        parts.pop()
    return parts or None


def name_keys(name: Any) -> FrozenSet[str]:
    """The spellings one function name is read under: the name as written
    (before the first parenthesis of a demangled signature, with compiler
    clone suffixes taken off), its qualified path joined with ``::`` and
    its last component, for a decodable mangled name; and for a qualified
    name (``ns::fn``, ``pkg.fn``) its last component too. An empty or
    missing name has none."""
    text = str(name or "").strip()
    if not text:
        return frozenset()
    head = text.split("(", 1)[0].strip()
    head = _CLONE_SUFFIX_RE.sub("", head) or head
    keys = {head}
    parts = _itanium_parts(head)
    if parts:
        keys.add("::".join(parts))
        keys.add(parts[-1])
    elif "::" in head:
        keys.add(head.rsplit("::", 1)[-1].strip())
    elif "." in head and not head.startswith("."):
        keys.add(head.rsplit(".", 1)[-1].strip())
    keys.discard("")
    return frozenset(keys)


def _qualified(keys: FrozenSet[str]) -> FrozenSet[str]:
    return frozenset(key for key in keys if "::" in key or "." in key)


def symbol_matches(record_name: Any, wanted_name: Any) -> bool:
    """Whether the name a record carries is the function ``wanted_name``
    names: any shared spelling of :func:`name_keys`, or a spelling of the
    record's name that is a wanted spelling with one more leading
    underscore (the Mach-O symbol of a C function). The wanted name is
    never relaxed. When both names are qualified (``zlib::inflate`` and
    ``other::inflate``) only the qualified spellings are compared: the last
    component is the join between a qualified name and an unqualified one,
    never between two namespaces."""
    record_keys = name_keys(record_name)
    wanted_keys = name_keys(wanted_name)
    if not record_keys or not wanted_keys:
        return False
    record_qualified = _qualified(record_keys)
    wanted_qualified = _qualified(wanted_keys)
    if record_qualified and wanted_qualified:
        return bool(record_qualified & wanted_qualified)
    if record_keys & wanted_keys:
        return True
    return any(key.startswith("_") and key[1:] in wanted_keys for key in record_keys)
