"""The only declared use of a PHP class that counts as reach: a bundle that a
Symfony application registers, and a provider that a Laravel application
registers. Everything else that names a class is evidence only."""

import json

import pytest

from analysis_lib.evidence.adapters.atom import extract as atom_extract
from analysis_lib.evidence.adapters.cdxgen import extract as cdxgen_extract
from analysis_lib.reachability import attribute_php_registrations

SYMFONY = "pkg:composer/symfony/framework-bundle@v7.0.0"
LARAVEL = "pkg:composer/laravel/framework@v11.0.0"
BUNDLE = "pkg:composer/acme/search-bundle@1.0.0"
PROVIDER = "pkg:composer/acme/search@1.0.0"
OTHER = "pkg:composer/acme/other@1.0.0"

BUNDLE_CLASS = "Acme\\SearchBundle\\AcmeSearchBundle"
PROVIDER_CLASS = "Acme\\Search\\SearchServiceProvider"
BUNDLES = "config/bundles.php"
PROVIDERS = "bootstrap/providers.php"


def _component(purl, occurrences=(), namespace=None, scope=None):
    component = {"type": "library", "bom-ref": purl, "purl": purl, "name": purl.split("/")[-1]}
    if namespace:
        component["properties"] = [{"name": "internal:Namespaces", "value": namespace}]
    if scope:
        component["scope"] = scope
    if occurrences:
        component["evidence"] = {
            "occurrences": [
                {"location": file, "line": line, "symbol": symbol}
                for file, line, symbol in occurrences
            ]
        }
    return component


def _site(file, name, kind="ref", path="", method=None, line=3):
    entry = {
        "file": file,
        "col": 1,
        "method": method or f"{file}:<global>",
        "module": name,
        "path": path,
        "kind": kind,
        "resolvedMethod": name,
    }
    if line is not None:
        entry["line"] = line
    return entry


def _registered(tmp_path, sites, components, earlier=()):
    """The records that the callsites ``sites`` become with the one BOM that
    holds ``components``."""
    path = tmp_path / "callsites.slices.json"
    path.write_text(json.dumps({"callsites": sites}), encoding="utf-8")
    document = {"components": components}
    records = atom_extract(None, callsites_files=[str(path)]).records
    occurrences = cdxgen_extract(document, source="sbom.cdx.json").records
    return attribute_php_registrations(
        [*records, *earlier], occurrences, lambda _record: [document]
    )


def _symfony(file=BUNDLES, name=BUNDLE_CLASS, purl=BUNDLE, **extra):
    return [_component(SYMFONY), _component(purl, [(file, 3, name)], **extra)]


def _laravel(file=PROVIDERS, name=PROVIDER_CLASS, purl=PROVIDER, **extra):
    return [_component(LARAVEL), _component(purl, [(file, 3, name)], **extra)]


@pytest.mark.parametrize(
    "file, name, components, purl",
    [
        (BUNDLES, BUNDLE_CLASS, _symfony, BUNDLE),
        ("web/Config/Bundles.php", BUNDLE_CLASS, _symfony, BUNDLE),
        (PROVIDERS, PROVIDER_CLASS, _laravel, PROVIDER),
        ("config/app.php", PROVIDER_CLASS, _laravel, PROVIDER),
        ("app/Config/app.php", PROVIDER_CLASS, _laravel, PROVIDER),
    ],
)
def test_a_registered_class_reaches_its_package(tmp_path, file, name, components, purl):
    [record] = _registered(tmp_path, [_site(file, name)], components(file=file))

    assert (record.kind, record.polarity, record.subject.purls) == ("usage", "positive", [purl])
    assert (record.locations[0].file, record.locations[0].line) == (file, 3)
    assert record.path and record.path[0].symbol == name
    [caveat] = [c for c in record.caveats if c.kind == "attributed"]
    assert name in caveat.detail and purl in caveat.detail
    # The evidence view cuts a longer detail.
    assert len(caveat.detail) <= 240


def test_a_windows_path_registers_like_any_other(tmp_path):
    sites = [_site("config\\bundles.php", BUNDLE_CLASS)]

    [record] = _registered(tmp_path, sites, _symfony())

    assert record.subject.purls == [BUNDLE]


@pytest.mark.parametrize(
    "site",
    [
        _site("src/Kernel.php", BUNDLE_CLASS, kind="extends"),
        _site("config/bundles.php", BUNDLE_CLASS, kind="extends"),
        _site("config/bundles.php", BUNDLE_CLASS, kind="attribute"),
        _site("config/bundles.php", BUNDLE_CLASS, kind="decltype"),
        _site("config/bundles.php", BUNDLE_CLASS, path="VERSION"),
        _site("config/bundles.php", BUNDLE_CLASS, kind="new"),
        _site("src/Controller/A.php", BUNDLE_CLASS, method="A->instanceofCheck"),
        _site("src/Controller/A.php", BUNDLE_CLASS),
        _site("config/bundles.php", BUNDLE_CLASS, method="config/bundles.php:<global>-><lambda>0"),
        _site("config/packages/search.php", BUNDLE_CLASS),
        _site("config/logging.php", BUNDLE_CLASS),
        _site("bundles.php", BUNDLE_CLASS),
        _site("vendor/acme/lib/config/bundles.php", BUNDLE_CLASS),
        _site("tests/app/config/bundles.php", BUNDLE_CLASS),
        _site("examples/demo/config/bundles.php", BUNDLE_CLASS),
        _site("config/bundles.php", BUNDLE_CLASS, line=None),
    ],
    ids=[
        "extends-implements-or-trait",
        "extends-in-bundles-file",
        "attribute",
        "type-hint",
        "constant",
        "construction",
        "instanceof-or-catch",
        "class-constant-in-a-controller",
        "closure",
        "other-config-file",
        "logging-config",
        "not-below-config",
        "library-under-vendor",
        "test-file",
        "example-file",
        "no-line",
    ],
)
def test_no_other_use_of_a_class_is_reach(tmp_path, site):
    components = [
        _component(SYMFONY),
        _component(LARAVEL),
        _component(BUNDLE, [(site["file"], 3, BUNDLE_CLASS)]),
    ]

    assert _registered(tmp_path, [site], components) == []


@pytest.mark.parametrize(
    "file, name, components",
    [
        # A Symfony file in a project without Symfony.
        (BUNDLES, BUNDLE_CLASS, [_component(BUNDLE, [(BUNDLES, 3, BUNDLE_CLASS)])]),
        # The same file in a Laravel project.
        (
            BUNDLES,
            BUNDLE_CLASS,
            [_component(LARAVEL), _component(BUNDLE, [(BUNDLES, 3, BUNDLE_CLASS)])],
        ),
        (
            BUNDLES,
            "Acme\\SearchBundle\\Kernel",
            _symfony(name="Acme\\SearchBundle\\Kernel"),
        ),
        # A facade alias.
        (
            "config/app.php",
            "Acme\\Search\\Facades\\Search",
            _laravel("config/app.php", "Acme\\Search\\Facades\\Search"),
        ),
        (PROVIDERS, PROVIDER_CLASS, [_component(PROVIDER, [(PROVIDERS, 3, PROVIDER_CLASS)])]),
        # A bundle and a framework that only the development install holds.
        (BUNDLES, BUNDLE_CLASS, _symfony(scope="optional")),
        (
            BUNDLES,
            BUNDLE_CLASS,
            [
                _component(SYMFONY, scope="optional"),
                _component(BUNDLE, [(BUNDLES, 3, BUNDLE_CLASS)]),
            ],
        ),
        (PROVIDERS, PROVIDER_CLASS, _laravel(scope="optional")),
        # No evidence of the package at the line, or of another class there.
        (BUNDLES, BUNDLE_CLASS, [_component(SYMFONY), _component(BUNDLE)]),
        (BUNDLES, BUNDLE_CLASS, _symfony(name="Acme\\Other\\Thing")),
    ],
    ids=[
        "no-symfony",
        "symfony-file-in-laravel",
        "class-not-named-bundle",
        "facade-alias",
        "no-laravel",
        "development-bundle",
        "development-framework",
        "development-provider",
        "no-evidence",
        "evidence-of-another-class",
    ],
)
def test_a_registration_that_is_no_reach(tmp_path, file, name, components):
    assert _registered(tmp_path, [_site(file, name)], components) == []


def test_another_package_on_the_line_gets_nothing(tmp_path):
    components = [*_symfony(), _component(OTHER, [(BUNDLES, 3, "Acme\\Other\\Types")])]

    [record] = _registered(tmp_path, [_site(BUNDLES, BUNDLE_CLASS)], components)

    assert record.subject.purls == [BUNDLE]


@pytest.mark.parametrize(
    "other",
    [
        _component(OTHER, [(BUNDLES, 3, BUNDLE_CLASS)]),
        _component(OTHER, namespace="Acme\\"),
    ],
    ids=["evidence", "namespace"],
)
def test_two_packages_answering_for_one_class_give_none(tmp_path, other):
    components = [*_symfony(), other]

    assert _registered(tmp_path, [_site(BUNDLES, BUNDLE_CLASS)], components) == []


def test_a_shorter_namespace_of_another_package_does_not_compete(tmp_path):
    components = [
        *_symfony(namespace="Acme\\SearchBundle\\"),
        _component(OTHER, namespace="Acme\\"),
    ]

    [record] = _registered(tmp_path, [_site(BUNDLES, BUNDLE_CLASS)], components)

    assert record.subject.purls == [BUNDLE]


def test_a_package_already_reached_gets_no_record(tmp_path):
    sites = [_site(BUNDLES, BUNDLE_CLASS)]
    [first] = _registered(tmp_path, sites, _symfony())

    assert _registered(tmp_path, sites, _symfony(), earlier=[first]) == []
