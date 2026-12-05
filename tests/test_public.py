"""Public acceptance tests for SPIFFE federation review."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from spiffefed import (
    STAGES,
    authorize_peer,
    federate,
    judge_freshness,
    parse_bundle,
    profile,
    run_federation,
    verify_svid,
)

TD = "prod.example"
PEER = "peer.example"
NOW = 1_700_000_000
EXPIRY = NOW + 600
BUNDLE_END = NOW + 3600
KID = "a" * 32
PEER_KID = "b" * 32
MATERIAL = "prod-material"
PEER_MATERIAL = "peer-material"


def key(kid=KID, material=MATERIAL):
    return {"kid": kid, "material": material, "use": "svid"}


def bundle(td=TD, sequence=3, not_after=BUNDLE_END, hint=600, profile_name="https_web", url=None, keys=None):
    if url is None:
        url = "https://bundle." + td + "/bundle" if profile_name == "https_web" else "spiffe://" + td + "/bundle"
    return {
        "trustDomain": td,
        "sequence": sequence,
        "notAfter": not_after,
        "refreshHint": hint,
        "endpoint": {"profile": profile_name, "url": url},
        "keys": [key()] if keys is None else list(keys),
    }


def payload(svid):
    return json.dumps(
        {
            "audience": list(svid["audience"]),
            "expiry": svid["expiry"],
            "issuedAt": svid["issuedAt"],
            "issuer": svid["issuer"],
            "serial": svid["serial"],
            "spiffeID": svid["spiffeID"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def svid(td=TD, path="workload/web", audience=("https://api.example.test",), expiry=EXPIRY, issued=NOW - 10, kid=KID, material=MATERIAL, issuer=None):
    body = {
        "spiffeID": "spiffe://" + td + "/" + path,
        "kid": kid,
        "audience": list(audience),
        "issuer": td if issuer is None else issuer,
        "expiry": expiry,
        "issuedAt": issued,
        "serial": "c" * 32,
        "signature": "",
    }
    body["signature"] = hmac.new(material.encode("ascii"), payload(body), hashlib.sha256).hexdigest()
    return body


def policy(domains=(TD, PEER), subjects=("spiffe://prod.example/workload/*",)):
    return {
        "trustDomains": list(domains),
        "audiences": ["https://api.example.test"],
        "subjects": list(subjects),
    }


def test_profile_and_bundle_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["profiles"] == ["https_web", "https_spiffe"]
    assert front["max_keys"] == 3 and front["max_sequence"] == 10**6
    assert parse_bundle(bundle())["state"] == "parsed"
    assert parse_bundle(bundle(td=PEER))["trustDomain"] == PEER

    with pytest.raises(ValueError):
        parse_bundle(bundle(td="Prod.Example"))

    with pytest.raises(ValueError):
        parse_bundle(bundle(sequence=0))

    with pytest.raises(ValueError):
        parse_bundle(bundle(hint=10))

    with pytest.raises(ValueError):
        parse_bundle(bundle(profile_name="https_other"))

    with pytest.raises(ValueError):
        parse_bundle(bundle(keys=[key(), key()]))

    with pytest.raises(ValueError):
        parse_bundle(bundle(keys=[]))

    with pytest.raises(ValueError):
        parse_bundle(bundle(keys=[key(material="m"), dict(key(material="m"), use="jwt")]))


def test_svid_proof_and_window():
    parsed = parse_bundle(bundle())
    verified = verify_svid(parsed, svid(), NOW)
    assert verified["state"] == "verified" and verified["stages"] == list(STAGES[:2])
    assert verified["spiffeID"] == "spiffe://prod.example/workload/web"
    assert verified["audience"] == ["https://api.example.test"]

    tail = svid()
    tail["signature"] = tail["signature"][:32] + "0" * 32
    with pytest.raises(ValueError):
        verify_svid(parsed, tail, NOW)

    with pytest.raises(ValueError):
        verify_svid(parsed, svid(expiry=NOW), NOW)

    with pytest.raises(ValueError):
        verify_svid(parsed, svid(issued=NOW + 1), NOW)

    with pytest.raises(ValueError):
        verify_svid(parsed, svid(td=PEER), NOW)

    with pytest.raises(ValueError):
        verify_svid(parsed, svid(kid="d" * 32), NOW)

    assert verify_svid(parsed, svid(audience=("https://other.example.test",)), NOW)["state"] == "verified"


def test_freshness_windows_and_floor():
    parsed = parse_bundle(bundle())
    verified = verify_svid(parsed, svid(), NOW)
    fresh = judge_freshness(verified, NOW, 3)
    assert fresh["state"] == "fresh" and fresh["stages"] == list(STAGES[:3])
    assert fresh["stale"] is False

    near = judge_freshness(verified, BUNDLE_END - 60, 1)
    assert near["stale"] is True

    with pytest.raises(ValueError):
        judge_freshness(verified, BUNDLE_END, 1)

    with pytest.raises(ValueError):
        judge_freshness(verified, NOW, 4)

    with pytest.raises(ValueError):
        judge_freshness(verified, NOW, 0)


def test_endpoint_profiles():
    parsed = parse_bundle(bundle())
    federated = federate([parsed], TD)
    assert federated["state"] == "federated" and federated["stages"] == list(STAGES[:4])

    wrong_host = parse_bundle(bundle(url="https://bundle.other.example/bundle"))
    with pytest.raises(ValueError):
        federate([wrong_host], TD)

    plain = parse_bundle(bundle(url="http://bundle.prod.example/bundle"))
    with pytest.raises(ValueError):
        federate([plain], TD)

    spiffe_profile = parse_bundle(bundle(profile_name="https_spiffe"))
    assert federate([spiffe_profile], TD)["endpoint"]["profile"] == "https_spiffe"

    wrong_td = parse_bundle(bundle(profile_name="https_spiffe", url="spiffe://other.example/bundle"))
    with pytest.raises(ValueError):
        federate([wrong_td], TD)

    with pytest.raises(ValueError):
        federate([parsed], PEER)

    with pytest.raises(ValueError):
        federate([parsed, parsed], TD)


def test_peer_policy_and_full_run():
    parsed = parse_bundle(bundle())
    verified = verify_svid(parsed, svid(), NOW)
    fresh = judge_freshness(verified, NOW, 1)
    federated = federate([fresh], TD)
    authorized = authorize_peer(federated, policy())
    assert authorized["state"] == "authorized" and authorized["stages"] == list(STAGES)

    with pytest.raises(ValueError):
        authorize_peer(federated, policy(domains=(PEER,)))

    with pytest.raises(ValueError):
        authorize_peer(federated, {"trustDomains": [TD], "audiences": ["https://other.test"], "subjects": ["spiffe://prod.example/workload/*"]})

    with pytest.raises(ValueError):
        authorize_peer(federated, policy(subjects=("spiffe://prod.example/other/*",)))

    with pytest.raises(ValueError):
        authorize_peer(federated, policy(subjects=("workload/*",)))

    out = run_federation([bundle()], svid(), policy(), now=NOW, floor=1)
    assert out["state"] == "authorized" and out["stages"] == list(STAGES)
    assert out["trustDomain"] == TD and out["profile"] == "https_web"
    assert out["sequence"] == 3 and out["stale"] is False

    again = run_federation([bundle()], svid(), policy(), now=NOW, floor=1)
    assert again == out

    stale = run_federation([bundle(not_after=NOW)], svid(), policy(), now=NOW)
    assert stale["stage"] == "freshness" and stale["stages"] == list(STAGES[:3])
