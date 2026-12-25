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
