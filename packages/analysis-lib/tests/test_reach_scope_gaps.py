"""A package whose uses the analyzers could not all have seen."""

from analysis_lib.findings.reach_scope import ReachScope, assess_reach

USED = "pkg:composer/phpmailer/phpmailer@v6.4.0"
UNSEEN = "pkg:composer/dompdf/dompdf@v3.1.4"
UNUSED = "pkg:composer/psr/log@3.0.2"


def _scope(gaps):
    return ReachScope(
        analyzers=["atom"],
        succeeded=True,
        analyzer_types={"atom": {"composer"}},
        reached_by={"atom": {USED}},
        gaps=gaps,
    )


def test_a_gap_makes_an_unreached_package_not_assessed_and_no_other():
    scope = _scope({UNSEEN: "PHP files were not read"})
    assert assess_reach(scope, UNSEEN) == ("not_assessed", [])
    assert assess_reach(scope, UNUSED) == ("unknown", ["atom"])


def test_a_gap_never_hides_a_reached_package():
    assert assess_reach(_scope({USED: "PHP files were not read"}), USED) == ("likely", ["atom"])
