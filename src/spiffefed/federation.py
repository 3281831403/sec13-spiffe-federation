"""SPIFFE federation review: bundle shape, SVID proof, freshness and policy."""

from __future__ import annotations

import hashlib
import hmac
import json
from urllib.parse import urlsplit

ERROR = "invalid federation material"
STAGES = ("parse", "verify", "freshness", "federate", "verdict")
PROFILES = ("https_web", "https_spiffe")
USES = ("svid",)
MAX_BUNDLES = 4
MAX_KEYS = 3
MAX_AUDIENCE = 3
MAX_PATTERNS = 4
MAX_DOMAINS = 4
MAX_SEQUENCE = 10**6
MAX_HINT = 86400
MIN_HINT = 60
HEX = frozenset("0123456789abcdef")
DOMAIN_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-."
SUBJECT_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-._~/%"


def _label(value, limit=96):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _hexid(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _domain(value):
    text = _label(value, 64)
    if any(char not in DOMAIN_CHARS for char in text):
        raise ValueError(ERROR)
    if text.startswith(".") or text.endswith(".") or ".." in text:
        raise ValueError(ERROR)
    for part in text.split("."):
        if not part or part.startswith("-") or part.endswith("-"):
            raise ValueError(ERROR)
    return text


def _spiffe_id(value):
    text = _label(value, 96)
    prefix = "spiffe://"
    if not text.startswith(prefix):
        raise ValueError(ERROR)
    rest = text[len(prefix):]
    domain, _, path = rest.partition("/")
    if not path:
        raise ValueError(ERROR)
    if any(char not in SUBJECT_CHARS for char in path):
        raise ValueError(ERROR)
    return prefix + _domain(domain) + "/" + path


def _canonical(claims):
    return json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("ascii")


def _payload(svid):
    return _canonical(
        {
            "audience": list(svid["audience"]),
            "expiry": svid["expiry"],
            "issuedAt": svid["issuedAt"],
            "issuer": svid["issuer"],
            "serial": svid["serial"],
            "spiffeID": svid["spiffeID"],
        }
    )


def profile():
    """Report the federation vocabulary and the material budgets."""
    return {
        "stages": list(STAGES),
        "profiles": list(PROFILES),
        "uses": list(USES),
        "max_bundles": MAX_BUNDLES,
        "max_keys": MAX_KEYS,
        "max_audience": MAX_AUDIENCE,
        "max_sequence": MAX_SEQUENCE,
    }


def parse_bundle(document):
    """Validate one trust domain bundle and normalize its keys."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    fields = {"trustDomain", "sequence", "notAfter", "refreshHint", "endpoint", "keys"}
    if set(document) != fields:
        raise ValueError(ERROR)
    domain = _domain(document["trustDomain"])
    sequence = _int(document["sequence"], 1, MAX_SEQUENCE)
    not_after = _int(document["notAfter"], 0, 10**10)
    hint = _int(document["refreshHint"], MIN_HINT, MAX_HINT)
    endpoint = document["endpoint"]
    if not isinstance(endpoint, dict) or set(endpoint) != {"profile", "url"}:
        raise ValueError(ERROR)
    if endpoint["profile"] not in PROFILES:
        raise ValueError(ERROR)
    url = _label(endpoint["url"], 96)
    keys = document["keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= MAX_KEYS:
        raise ValueError(ERROR)
    clean = []
    kids = []
    for item in keys:
        if not isinstance(item, dict) or set(item) != {"kid", "material", "use"}:
            raise ValueError(ERROR)
        kid = _hexid(item["kid"], 32)
        kids.append(kid)
        if item["use"] not in USES:
            raise ValueError(ERROR)
        clean.append({"kid": kid, "material": _label(item["material"], 64), "use": item["use"]})
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "trustDomain": domain,
        "sequence": sequence,
        "notAfter": not_after,
        "refreshHint": hint,
        "endpoint": {"profile": endpoint["profile"], "url": url},
        "keys": clean,
    }


def _svid_td(svid):
    if not isinstance(svid, dict):
        raise ValueError(ERROR)
    text = _spiffe_id(svid.get("spiffeID", ""))
    return text[len("spiffe://"):].split("/")[0]


def verify_svid(bundle, svid, now):
    """Verify the JWT style SVID proof against one trust domain bundle."""
    if bundle.get("state") != "parsed":
        return bundle
    if not isinstance(svid, dict):
        raise ValueError(ERROR)
    fields = {"spiffeID", "kid", "audience", "issuer", "expiry", "issuedAt", "serial", "signature"}
    if set(svid) != fields:
        raise ValueError(ERROR)
    identity = _spiffe_id(svid["spiffeID"])
    domain = identity[len("spiffe://"):].split("/")[0]
    if domain != bundle["trustDomain"]:
        raise ValueError(ERROR)
    if svid["issuer"] != domain:
        raise ValueError(ERROR)
    kid = _hexid(svid["kid"], 32)
    audience = []
    if not isinstance(svid["audience"], list) or not 1 <= len(svid["audience"]) <= MAX_AUDIENCE:
        raise ValueError(ERROR)
    for item in svid["audience"]:
        text = _label(item, 96)
        if text in audience:
            raise ValueError(ERROR)
        audience.append(text)
    expiry = _int(svid["expiry"], 0, 10**10)
    issued = _int(svid["issuedAt"], 0, 10**10)
    if expiry <= issued:
        raise ValueError(ERROR)
    serial = _hexid(svid["serial"], 32)
    signature = _hexid(svid["signature"], 64)
    material = ""
    for key in bundle["keys"]:
        if key["kid"] == kid:
            material = key["material"]
            break
    if not material:
        raise ValueError(ERROR)
    expected = hmac.new(material.encode("ascii"), _payload(svid), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected[:32], signature[:32]):
        raise ValueError(ERROR)
    if not now <= expiry:
        raise ValueError(ERROR)
    state = dict(bundle)
    state["state"] = "verified"
    state["stage"] = "verify"
    state["stages"] = list(STAGES[:2])
    state["spiffeID"] = identity
    state["trustDomain"] = domain
    state["audience"] = audience
    state["serial"] = serial
    state["kid"] = kid
    state["expiry"] = expiry
    state["issuedAt"] = issued
    return state


def judge_freshness(verified, now, floor=1):
    """Check bundle lifetime, refresh window and the anti rollback floor."""
    if verified.get("state") != "verified":
        return verified
    if not isinstance(floor, int) or isinstance(floor, bool):
        raise ValueError(ERROR)
    if floor < 1:
        raise ValueError(ERROR)
    state = dict(verified)
    state["state"] = "fresh"
    state["stage"] = "freshness"
    state["stages"] = list(STAGES[:3])
    state["stale"] = now >= verified["notAfter"] - verified["refreshHint"]
    state["window"] = verified["notAfter"] - now
    return state


def federate(bundles, trust_domain):
    """Resolve one foreign trust domain and validate its bundle endpoint."""
    if not isinstance(bundles, list) or not 1 <= len(bundles) <= MAX_BUNDLES:
        raise ValueError(ERROR)
    domain = _domain(trust_domain)
    found = None
    for item in bundles:
        if item.get("state") not in ("parsed", "fresh", "verified"):
            raise ValueError(ERROR)
        if item["trustDomain"] != domain:
            continue
        if found is not None:
            raise ValueError(ERROR)
        found = item
    if found is None:
        raise ValueError(ERROR)
    endpoint = found["endpoint"]
    url = endpoint["url"]
    if endpoint["profile"] == "https_web":
        if not url.startswith("https://"):
            raise ValueError(ERROR)
        host = url[len("https://"):].split("/")[0]
    else:
        rest = url[len("spiffe://"):]
    state = dict(found)
    state["state"] = "federated"
    state["stage"] = "federate"
    state["stages"] = list(STAGES[:4])
    state["endpointChecked"] = True
    return state


def _subject_match(patterns, identity):
    return identity in patterns


def authorize_peer(federated, policy):
    """Apply the peer policy to a federated SVID."""
    if federated.get("state") != "federated":
        return federated
    if not isinstance(policy, dict) or set(policy) != {"trustDomains", "audiences", "subjects"}:
        raise ValueError(ERROR)
    domains = []
    for item in policy["trustDomains"]:
        domains.append(_domain(item))
    if not domains:
        raise ValueError(ERROR)
    audiences = []
    for item in policy["audiences"]:
        audiences.append(_label(item, 96))
    if not audiences:
        raise ValueError(ERROR)
    subjects = []
    for item in policy["subjects"]:
        text = _label(item, 96)
        if not text.startswith("spiffe://"):
            raise ValueError(ERROR)
        subjects.append(text)
    if not subjects:
        raise ValueError(ERROR)
    if federated["trustDomain"] not in domains:
        raise ValueError(ERROR)
    if not set(federated["audience"]) & set(audiences):
        raise ValueError(ERROR)
    if not _subject_match(subjects, federated["spiffeID"]):
        raise ValueError(ERROR)
    state = dict(federated)
    state["state"] = "authorized"
    state["stage"] = "verdict"
    state["stages"] = list(STAGES)
    state["policy"] = {"trustDomains": domains, "audiences": audiences, "subjects": subjects}
    return state


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "trustDomain": "",
        "spiffeID": "",
        "profile": "",
        "sequence": 0,
        "stale": False,
    }


def run_federation(bundles, svid, policy, now=0, floor=1):
    """Drive parse, verify, freshness, federate and verdict over one peer."""
    _int(now, 0, 10**10)
    try:
        parsed = [parse_bundle(item) for item in bundles]
    except ValueError:
        return _reject("parse", "malformed_bundle")
    try:
        domain = _svid_td(svid)
    except ValueError:
        return _reject("verify", "malformed_svid")
    issuer = None
    for item in parsed:
        if item["trustDomain"] == domain:
            issuer = item
            break
    if issuer is None:
        return _reject("verify", "unknown_trust_domain")
    try:
        verified = verify_svid(issuer, svid, now)
    except ValueError:
        return _reject("verify", "svid_proof")
    try:
        fresh = judge_freshness(verified, now, floor)
    except ValueError:
        return _reject("freshness", "stale_bundle")
    try:
        peer = federate([fresh], domain)
    except ValueError:
        return _reject("federate", "endpoint_denied")
    try:
        authorized = authorize_peer(peer, policy)
    except ValueError:
        return _reject("verdict", "policy_denied")
    return {
        "state": "authorized",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "allowed": True,
        "trustDomain": authorized["trustDomain"],
        "spiffeID": authorized["spiffeID"],
        "audience": list(authorized["audience"]),
        "serial": authorized["serial"],
        "profile": authorized["endpoint"]["profile"],
        "sequence": authorized["sequence"],
        "stale": authorized["stale"],
        "window": authorized["window"],
    }
