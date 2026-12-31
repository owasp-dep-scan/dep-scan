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
#: PHP projects also keep their tests in ``unittests``.
_PHP_TEST_DIRS = _TEST_DIRS | {"unittests"}
_TEST_FILE = re.compile(r"(^|/)(test_[^/]*|[^/]*_test)\.[^/]+$|(^|/)[^/]*\.(test|spec)\.[^.]+$")
_TEST_TREE = re.compile(r"(^|/)src/test/")
#: The Maven, Gradle and Kotlin Multiplatform layout, up to the source root:
#: ``src/main/kotlin``, ``src/jvmMain/kotlin``. The directories below it are
#: package names, which say nothing about the code.
_SOURCE_ROOT = re.compile(r"((?:^|.*?/)src/([^/]+)/(?:java|kotlin|scala|groovy)/)")
#: The source sets such a build compiles for its tests, such as
#: ``commonTest``, ``integrationTest``, ``testDebug`` and ``testFixtures``.
_TEST_SOURCE_SET = re.compile(r"test([A-Z].*)?|.*Test")
#: The directories that hold installed or copied libraries.
_LIBRARY_DIRS = frozenset({"vendor", "node_modules", "bower_components", "site-packages"})
#: The dotted test file names alone, such as ``mysql.test.php``.
_DOTTED_TEST_FILE = re.compile(r"(^|/)[^/]*\.(test|spec)\.[^.]+$")


def in_library_directory(relative_file: str) -> bool:
    """Whether the source-root-relative file sits in a directory that holds
    installed or copied libraries. A package directory of that name below a
    source root such as ``src/main/kotlin`` is the project's own."""
    path = str(relative_file or "").replace(os.sep, "/")
    source_root = _SOURCE_ROOT.match(path)
    directories = (source_root[1] if source_root else path).split("/")[:-1]
    return not _LIBRARY_DIRS.isdisjoint(directories)


def test_or_example_path(relative_file: str) -> Optional[str]:
    """``test path`` or ``example path`` when the source-root-relative file
    sits in test or example code, else ``None``. A file with an extension
    only PHP uses is judged by :func:`php_test_or_example_path`.

    The forward-slash form is the only form a record location carries, so
    the rule reads one spelling on every platform.
    """
    if str(relative_file or "").lower().endswith(PHP_ONLY_EXTENSIONS):
        return php_test_or_example_path(relative_file)
    return _test_or_example_path(relative_file, _TEST_DIRS, _TEST_FILE)


def php_test_or_example_path(relative_file: str) -> Optional[str]:
    """:func:`test_or_example_path` for a file known to be PHP.

    A folder or a dotted name such as ``mysql.test.php`` makes a test. A name
    like ``test_smtp.php``, ``cli_test.php`` or ``SpeedTest.php`` does not: a
    web server serves such a page like any other, and calling it a test hides
    what it reaches. A test kept outside every test folder is counted as
    application code.
    """
    return _test_or_example_path(relative_file, _PHP_TEST_DIRS, _DOTTED_TEST_FILE)


def _test_or_example_path(
    relative_file: str, test_dirs: frozenset, test_file: re.Pattern
) -> Optional[str]:
    path = str(relative_file or "").replace(os.sep, "/")
    if not path:
        return None
    if _TEST_TREE.search(path):
        return "test path"
    source_root = _SOURCE_ROOT.match(path)
    if source_root and _TEST_SOURCE_SET.fullmatch(source_root[2]):
        return "test path"
    directories = (source_root[1] if source_root else path).lower().split("/")[:-1]
    if any(part in test_dirs for part in directories) or test_file.search(path):
        return "test path"
    if any(part in _EXAMPLE_DIRS for part in directories):
        return "example path"
    return None
