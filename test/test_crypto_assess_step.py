"""The plan step for a certificate the algorithm tables cannot assess.

cdxgen#5089 puts a certificate whose signature OID no table classifies, or
that states no signature, under a seventh group. cdxgen composes no plan
(its items carry only the generic "see the component's migration
properties" step), so the dep-scan plan gives such a certificate an
``assess`` step: identify the signature algorithm, or confirm that the
certificate is meant to be unsigned. The step names the certificate, reads
no key material and applies nothing.
"""

import copy
import json
import os

from analysis_lib.findings import schemas

from depscan.lib import crypto_plan, crypto_view

READINESS = os.path.join(os.path.dirname(__file__), "data", "crypto-pq-readiness")
MTC = os.path.join(READINESS, "mtc-reported", "mtc-reported.cbom.json")
ID_ALG_UNSIGNED = "1.3.6.1.5.5.7.6.36"


def _document():
    with open(MTC, encoding="utf-8") as handle:
        return json.load(handle)


def _plan(document):
    view = crypto_view.view([], [], None, documents=[document])
    plan = crypto_plan.build_plan(view)
    schemas.validate("depscan-crypto-plan", plan)
    return plan


def test_the_reported_certificates_each_get_an_assess_step():
    plan = _plan(_document())
    assert plan["outcome"] == "steps"
    steps = {step["assets"][0]["name"]: step for step in plan["steps"]}
    assert {step["kind"] for step in steps.values()} == {"assess"}
    assert set(steps) == {"mtc-ca", "site.example (simulated)"}
    no_oid = steps["mtc-ca"]
    assert no_oid["title"] == "Identify the signature algorithm of the certificate mtc-ca"
    assert "names no signature algorithm" in no_oid["detail"]
    unknown = steps["site.example (simulated)"]
    assert "1.3.6.1.5.5.7.6.67" in unknown["title"]
    assert unknown["fact"] == "cdx:crypto:signatureAlgorithmOid=1.3.6.1.5.5.7.6.67"
    for step in steps.values():
        assert step["closes"] == 0 and step["resolves"] == []
        assert step["assets"][0]["actions"] == ["inventory", "unassessed"]


def test_a_certificate_stating_no_signature_is_confirmed_not_identified():
    document = copy.deepcopy(_document())
    for component in document["components"]:
        if component.get("bom-ref") == "certificate/mtc-ca":
            component.setdefault("properties", []).append(
                {"name": "cdx:crypto:signatureAlgorithmOid", "value": ID_ALG_UNSIGNED}
            )
    plan = _plan(document)
    step = next(s for s in plan["steps"] if s["assets"][0]["name"] == "mtc-ca")
    assert step["title"] == "Confirm the certificate mtc-ca is meant to be unsigned"
    assert step["fact"] == f"cdx:crypto:signatureAlgorithmOid={ID_ALG_UNSIGNED}"
    assert "meant to be unsigned" in step["command"]


def test_the_step_shows_no_key_material_and_names_no_edit():
    plan = _plan(_document())
    text = json.dumps(plan["steps"])
    document = _document()
    for component in document["components"]:
        props = (component.get("cryptoProperties") or {}).get("relatedCryptoMaterialProperties")
        for fingerprint in (props or {}).get("fingerprint", {}).values():
            assert str(fingerprint) not in text
        if props and props.get("value"):
            assert str(props["value"]) not in text
    for step in plan["steps"]:
        assert "dep-scan reads no key material and applies nothing" in step["source"]


def test_the_assess_kind_ranks_last_and_the_markdown_has_its_section():
    plan = _plan(_document())
    assert crypto_plan.KINDS[-1] == "assess"
    markdown = crypto_plan.plan_markdown(plan)
    assert "## Assess a certificate the algorithm tables cannot classify" in markdown
    assert "mtc-ca" in markdown
