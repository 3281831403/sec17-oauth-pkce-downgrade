"""PKCE binding for an authorization-code token endpoint.

Ordered stages: client parse, challenge admission, verifier proof, code
binding, single-use redemption, token issue.  Every stage is a pure function
over the previous state, so a refusal keeps the reason and the stages already
crossed, and repeating an identical input yields an identical result.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re

ERROR = "invalid pkce request"
STAGES = ("parse", "challenge", "verify", "bind", "redeem", "issue")
METHODS = ("S256", "plain")
TTL_MIN = 30
TTL_MAX = 300
MAX_URIS = 4
MAX_SCOPES = 4
CHALLENGE_LEN = 43
CLIENT_ID = re.compile(r"^[a-z][a-z0-9-]{5,31}$")
CODE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
VERIFIER = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
SCOPE = re.compile(r"^[a-z][a-z0-9:._-]{2,31}$")
URI = re.compile(r"^https://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(/[a-z0-9._~/-]*)?$")
B64 = re.compile(r"^[A-Za-z0-9_-]+$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _s256(verifier):
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def profile():
    """Report the vocabulary and the numeric windows of the flow."""
    return {
        "stages": list(STAGES),
        "methods": list(METHODS),
        "code_ttl": [TTL_MIN, TTL_MAX],
        "redirect_uris": [1, MAX_URIS],
        "verifier": [43, 128],
        "challenge_len": CHALLENGE_LEN,
        "scopes": [1, MAX_SCOPES],
    }


def compile_client(document):
    """Validate the client registration document."""
    if not isinstance(document, dict) or set(document) != {"client"}:
        _fail()
    raw = _exact(
        document["client"],
        ("client_id", "redirect_uris", "methods", "code_ttl", "require_pkce"),
    )
    client_id = raw["client_id"]
    if not isinstance(client_id, str) or CLIENT_ID.match(client_id) is None:
        _fail()
    uris = []
    for item in _items(raw["redirect_uris"], 1, MAX_URIS):
        text = _text(item, 96)
        if URI.match(text) is None or text in uris:
            _fail()
        uris.append(text)
    methods = []
    for item in _items(raw["methods"], 1, len(METHODS)):
        if item not in METHODS or item in methods:
            _fail()
        methods.append(item)
    ttl = _int(raw["code_ttl"], TTL_MIN, TTL_MAX)
    if not isinstance(raw["require_pkce"], bool):
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "client_id": client_id,
        "redirect_uris": uris,
        "methods": methods,
        "code_ttl": ttl,
        "require_pkce": raw["require_pkce"],
    }


def begin_authorization(parsed, request, now):
    """Admit the authorization request and mint the code for the challenge."""
    if parsed.get("state") != "parsed":
        return parsed
    req = _object(request, ("redirect_uri", "scope"), ("code_challenge", "code_challenge_method"))
    uri = _text(req["redirect_uri"], 96)
    if uri not in parsed["redirect_uris"]:
        return _skip("challenge", "redirect")
    scopes = []
    for item in _items(req["scope"], 1, MAX_SCOPES):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in scopes:
            _fail()
        scopes.append(text)
    challenge = req.get("code_challenge")
    method = req.get("code_challenge_method")
    if challenge is None or method is None:
        if challenge is not None or method is not None:
            return _skip("challenge", "downgrade")
        if parsed["require_pkce"]:
            return _skip("challenge", "downgrade")
        challenge, method = "", "none"
    else:
        if method not in parsed["methods"]:
            return _skip("challenge", "downgrade")
        if method == "plain" and parsed["require_pkce"]:
            return _skip("challenge", "downgrade")
        if not isinstance(challenge, str):
            _fail()
        if method == "S256":
            if len(challenge) != CHALLENGE_LEN or B64.match(challenge) is None:
                _fail()
        elif VERIFIER.match(challenge) is None:
            _fail()
    stamp = _int(now, 0, 10 ** 9)
    material = "\n".join([parsed["client_id"], uri, method, challenge, ",".join(scopes)])
    code = base64.urlsafe_b64encode(
        hashlib.sha256(material.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")[:32]
    return {
        "state": "challenged",
        "stage": "challenge",
        "stages": list(STAGES[:2]),
        "client_id": parsed["client_id"],
        "redirect_uri": uri,
        "code": code,
        "code_ttl": parsed["code_ttl"],
        "method": method,
        "challenge": challenge,
        "scopes": scopes,
        "issued_at": stamp,
    }


def exchange_verifier(challenged, verifier, now):
    """Prove possession of the verifier behind the recorded challenge."""
    if challenged.get("state") != "challenged":
        return challenged
    text = _text(verifier, 128, 43)
    if VERIFIER.match(text) is None:
        _fail()
    if challenged["method"] == "S256":
        expected = _s256(text)
    else:
        expected = text
    if not hmac.compare_digest(expected, challenged["challenge"]):
        return _skip("verify", "verifier")
    stamp = _int(now, 0, 10 ** 9)
    state = dict(challenged)
    state.update(
        {
            "state": "verified",
            "stage": "verify",
            "stages": list(STAGES[:3]),
            "verified_at": stamp,
        }
    )
    return state


def bind_code(verified, record):
    """Tie the redeemed record to the client, redirect target and code."""
    if verified.get("state") != "verified":
        return verified
    rec = _exact(record, ("code", "client_id", "redirect_uri", "used"))
    code = _text(rec["code"], 64, 16)
    if CODE.match(code) is None:
        _fail()
    client = _text(rec["client_id"], 32)
    uri = _text(rec["redirect_uri"], 96)
    if not isinstance(rec["used"], bool):
        _fail()
    if uri != verified["redirect_uri"]:
        return _skip("bind", "redirect")
    if client != verified["client_id"]:
        return _skip("bind", "client")
    if code != verified["code"]:
        return _skip("bind", "code")
    state = dict(verified)
    state.update(
        {
            "state": "bound",
            "stage": "bind",
            "stages": list(STAGES[:4]),
            "used": rec["used"],
        }
    )
    return state


def consume_code(bound, used, now):
    """Redeem the code at most once inside its lifetime."""
    if bound.get("state") != "bound":
        return bound
    if bound["used"]:
        return _skip("redeem", "used")
    entries = _items(used, 0, 128)
    seen = []
    for item in entries:
        text = _text(item, 64, 16)
        if CODE.match(text) is None:
            _fail()
        seen.append(text)
    stamp = _int(now, 0, 10 ** 9)
    age = stamp - bound["issued_at"]
    if age < 0 or age > bound["code_ttl"]:
        return _skip("redeem", "expired")
    if bound["code"] in seen:
        return _skip("redeem", "replay")
    state = dict(bound)
    state.update(
        {
            "state": "consumed",
            "stage": "redeem",
            "stages": list(STAGES[:5]),
            "redeemed_at": stamp,
            "seen": seen,
        }
    )
    return state


def issue_tokens(consumed, requested):
    """Issue a token only for scopes the authorization actually carried."""
    if consumed.get("state") != "consumed":
        return consumed
    asked = []
    for item in _items(requested, 1, MAX_SCOPES):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in asked:
            _fail()
        asked.append(text)
    cursor = 0
    for item in asked:
        try:
            cursor = consumed["scopes"].index(item, cursor) + 1
        except ValueError:
            return _skip("issue", "scope")
    digest = hashlib.sha256(
        "{}:{}:{}".format(consumed["client_id"], consumed["code"], ",".join(asked)).encode("ascii")
    ).hexdigest()[:24]
    return {
        "state": "issued",
        "stage": "issue",
        "stages": list(STAGES),
        "allowed": True,
        "access_token": "at_" + digest,
        "scopes": asked,
        "expires_at": consumed["redeemed_at"] + consumed["code_ttl"],
        "redirect_uri": consumed["redirect_uri"],
    }


def run_pkce(document, request, verifier, record, used, requested, now):
    """Drive parse, challenge, verify, bind, redeem and issue in order."""
    try:
        parsed = compile_client(document)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_client")
    try:
        challenged = begin_authorization(parsed, request, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("challenge", "malformed_request")
    if challenged["state"] != "challenged":
        return challenged
    try:
        verified = exchange_verifier(challenged, verifier, now)
    except (ValueError, TypeError):
        return _rejected("verify", "malformed_verifier")
    if verified["state"] != "verified":
        return verified
    try:
        bound = bind_code(verified, record)
    except (ValueError, TypeError, KeyError):
        return _rejected("bind", "malformed_record")
    if bound["state"] != "bound":
        return bound
    try:
        consumed = consume_code(bound, used, now)
    except (ValueError, TypeError):
        return _rejected("redeem", "malformed_history")
    if consumed["state"] != "consumed":
        return consumed
    try:
        return issue_tokens(consumed, requested)
    except (ValueError, TypeError):
        return _rejected("issue", "malformed_scopes")