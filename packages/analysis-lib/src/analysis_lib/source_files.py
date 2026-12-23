"""Which source files are PHP, and which sit in test or example code.

The joins, the crypto presence rule and the source coverage check read these
definitions, so this module imports nothing from them.
"""

import os
import re
from typing import Optional

#: The file extensions that only PHP uses.
PHP_ONLY_EXTENSIONS = (
    ".php",
    ".phtml",
    ".pht",
    ".php3",
    ".php4",
    ".php5",
    ".php7",
    ".php8",
    ".phps",
)

#: The extensions PHP projects use and other projects do too (C sources
#: include ``.inc`` files, for one). A file so named is PHP only when it
#: holds an open tag.
PHP_SHARED_EXTENSIONS = (
    ".inc",
    ".ctp",
    ".module",
    ".install",
    ".theme",
    ".profile",
    ".engine",
)

#: Every extension a PHP source file has.
PHP_SOURCE_EXTENSIONS = PHP_ONLY_EXTENSIONS + PHP_SHARED_EXTENSIONS

#: The directory names and file-name shapes that put a use in test or
#: example code. Kept conservative: a directory named ``test`` or
#: ``tests``, the Maven and Gradle ``src/test`` tree, Python's ``test_``
#: prefix, the ``_test`` suffix of Go, Rust and Kotlin, and the
#: ``.test.``/``.spec.`` file names of JavaScript, all under the source
#: root, with forward slashes.
_TEST_DIRS = frozenset({"test", "tests", "__tests__", "spec", "specs", "e2e", "testdata"})
_EXAMPLE_DIRS = frozenset({"example", "examples", "samples", "sample"})
_TEST_FILE = re.compile(r"(^|/)(test_[^/]*|[^/]*_test)\.[^/]+$|(^|/)[^/]*\.(test|spec)\.[^.]+$")
_TEST_TREE = re.compile(r"(^|/)src/test/")


def test_or_example_path(relative_file: str) -> Optional[str]:
    """``test path`` or ``example path`` when the source-root-relative file
    sits in test or example code, else ``None``.

    The forward-slash form is the only form a record location carries, so
    the rule reads one spelling on every platform.
    """
    path = str(relative_file or "").replace(os.sep, "/")
    if not path:
        return None
    if _TEST_TREE.search(path):
        return "test path"
    parts = path.lower().split("/")
    if any(part in _TEST_DIRS for part in parts[:-1]) or _TEST_FILE.search(path):
        return "test path"
    if any(part in _EXAMPLE_DIRS for part in parts[:-1]):
        return "example path"
    return None
