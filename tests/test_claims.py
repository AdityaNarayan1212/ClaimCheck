import io
import json
import urllib.error

from claimcheck import claims as claims_mod
from claimcheck.claims import extract_claims, extract_claims_heuristic
from claimcheck.models import Capability


def _caps(claims):
    return {c.capability for c in claims}


def test_heuristic_finds_each_capability():
    assert Capability.NETWORK in _caps(extract_claims_heuristic("Fetches data from the web API"))
    assert Capability.FILE_WRITE in _caps(extract_claims_heuristic("Saves a report to disk"))
    assert Capability.SUBPROCESS in _caps(extract_claims_heuristic("Runs git and npm for you"))


def test_heuristic_quiet_on_plain_text():
    text = "Give this skill a table and it returns the same table with aligned columns."
    assert extract_claims_heuristic(text) == []


def test_llm_success(monkeypatch):
    payload = {
        "response": json.dumps(
            {
                "capabilities": [
                    {"name": "Network", "evidence": "calls an API"},
                    {"name": "network", "evidence": "duplicate"},
                    {"name": "teleport", "evidence": "invalid name"},
                ]
            }
        )
    }
    monkeypatch.setattr(
        claims_mod.urllib.request,
        "urlopen",
        lambda *a, **k: io.BytesIO(json.dumps(payload).encode()),
    )
    claims, notes = extract_claims("anything", llm_model="tiny")
    assert [(c.capability, c.evidence) for c in claims] == [(Capability.NETWORK, "calls an API")]
    assert "tiny" in notes[0]


def test_llm_failure_falls_back_to_heuristics(monkeypatch):
    def boom(*a, **k):
        raise urllib.error.URLError("refused")

    monkeypatch.setattr(claims_mod.urllib.request, "urlopen", boom)
    claims, notes = extract_claims("Saves notes", llm_model="tiny")
    assert Capability.FILE_WRITE in _caps(claims)
    assert "failed" in notes[0]


def test_llm_bad_json_falls_back(monkeypatch):
    monkeypatch.setattr(
        claims_mod.urllib.request,
        "urlopen",
        lambda *a, **k: io.BytesIO(json.dumps({"response": "not json"}).encode()),
    )
    _, notes = extract_claims("Saves notes", llm_model="tiny")
    assert "failed" in notes[0]
