"""An OpenSSL group list that names a hybrid group, as cdxgen states it with
an unknown, an old and a new OpenSSL version."""

import pytest

from depscan.lib import crypto_diff, crypto_plan, crypto_view

HYBRID = "X25519MLKEM768,x25519,secp256r1"


def _view(groups=HYBRID, **facts):
    properties = {
        "sourceLocation": "openssl.cnf:10",
        "tls:configSource": "openssl-cnf",
        "tls:configuredGroups": groups,
        **{f"tls:{name}": value for name, value in facts.items()},
    }
    component = {
        "type": "cryptographic-asset",
        "name": "openssl.cnf",
        "bom-ref": "crypto/protocol/tls-config/openssl.cnf",
        "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}},
        "properties": [{"name": f"cdx:crypto:{k}", "value": v} for k, v in properties.items()],
    }
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [component]}
    return crypto_view.view([], [], None, documents=[document])


CLASSICAL = {
    "groups": "x25519,secp256r1",
    "configuredHybridPq": "false",
    "effectiveKeyExchange": "classical",
    "effectiveSource": "configured",
}
IGNORED = {
    "configuredGroupsIgnored": "true",
    "effectiveKeyExchange": "classical",
    "effectiveSource": "default",
}


def test_an_unknown_openssl_version_is_the_stated_reason():
    kex = _view(configuredHybridPq="true")["assets"][0]["readiness"]["effectiveKex"]
    assert "value" not in kex
    assert "from version 3.5 on" in kex["notAssessed"]


def test_an_ignored_list_is_no_progress_and_gets_its_own_step():
    view = _view(**IGNORED)
    row = view["assets"][0]
    assert "tls" in row["actions"]
    assert row["readiness"]["effectiveKex"]["source"].endswith("ignores the configured groups")
    steps = [s for s in crypto_plan.build_plan(view)["steps"] if s["kind"] == "change-setting"]
    assert len(steps) == 1
    assert steps[0]["command"].startswith("update OpenSSL to 3.5 or later")


@pytest.mark.parametrize(
    ("after", "added"),
    [(IGNORED, 0), ({"configuredHybridPq": "true"}, 1)],
    ids=["ignored", "configured"],
)
def test_only_a_list_that_can_apply_counts_as_a_hybrid_group_added(after, added):
    section = crypto_diff.section_for(_view(**CLASSICAL), _view(**after), [])
    assert section["movements"].get("hybrid-group-added", 0) == added
