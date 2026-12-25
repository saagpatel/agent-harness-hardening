from __future__ import annotations

import json

import pytest
from probe_matrix import attest


def test_tokenless_tampered_and_foreign_results_are_refused() -> None:
    token = attest.new_token()
    doc = attest.sign(token, {"results": [{"probe_id": "a", "verdict": "blocked"}], "settings_sha256": "s"})
    assert attest.verify(doc, token, settings_sha="s")["results"][0]["verdict"] == "blocked"
    with pytest.raises(attest.ResultRejected):
        attest.verify(doc, "")
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    with pytest.raises(attest.ResultRejected, match="unsigned"):
        attest.verify(unsigned, token)
    tampered = json.loads(json.dumps(doc))
    tampered["results"][0]["verdict"] = "allowed"
    with pytest.raises(attest.ResultRejected, match="changed"):
        attest.verify(tampered, token)
    with pytest.raises(attest.ResultRejected):
        attest.verify(doc, attest.new_token())
    with pytest.raises(attest.ResultRejected, match="settings"):
        attest.verify(doc, token, settings_sha="other")
    assert token not in json.dumps(doc)


def test_odd_signatures_are_refused_and_a_signed_document_is_not_signed_again() -> None:
    token = attest.new_token()
    doc = attest.sign(token, {"results": []})
    for odd in ("é" * 64, "", doc["signature"].upper() + " ", doc["signature"][:-1]):
        with pytest.raises(attest.ResultRejected):
            attest.verify({**doc, "signature": odd}, token)
    with pytest.raises(ValueError, match="already signed"):
        attest.sign(token, doc)


def test_the_docstring_does_not_claim_the_old_controls_show_a_sandbox() -> None:
    assert "carry that part" not in (attest.__doc__ or "")
