"""Public acceptance tests for PKCE code binding."""

from __future__ import annotations

import base64
import hashlib

import pytest

from pkceguard import (
    STAGES,
    begin_authorization,
    bind_code,
    compile_client,
    consume_code,
    exchange_verifier,
    issue_tokens,
    profile,
    run_pkce,
)

CID = "client-7f3a"
URI = "https://rp.example/cb"
VERIFIER = "v" * 43 + "." + "Q" * 12
OTHER = "w" * 60


def s256(text):
    digest = hashlib.sha256(text.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def client(**over):
    raw = {
        "client_id": CID,
        "redirect_uris": [URI],
        "methods": ["S256"],
        "code_ttl": 120,
        "require_pkce": True,
    }
    raw.update(over)
    return {"client": raw}


def request(**over):
    raw = {"redirect_uri": URI, "scope": ["read:orders"]}
    raw["code_challenge"] = s256(VERIFIER)
    raw["code_challenge_method"] = "S256"
    raw.update(over)
    for key in [k for k, v in raw.items() if v is None]:
        raw.pop(key)
    return raw


def parsed(**over):
    return compile_client(client(**over))


def challenged(**over):
    return begin_authorization(parsed(), request(**over), 1000)


def verified(**over):
    return exchange_verifier(challenged(), VERIFIER, 1000)


def record(**over):
    raw = {
        "code": challenged()["code"],
        "client_id": CID,
        "redirect_uri": URI,
        "used": False,
    }
    raw.update(over)
    return raw


def bound(**over):
    return bind_code(verified(), record(**over))


def test_client_document_windows_are_inclusive():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["code_ttl"] == [30, 300]
    assert front["challenge_len"] == 43

    assert compile_client(client(code_ttl=30))["code_ttl"] == 30
    assert compile_client(client(code_ttl=300))["code_ttl"] == 300
    with pytest.raises(ValueError):
        compile_client(client(code_ttl=301))


def test_authorization_refuses_an_implicit_method():
    silent = {"redirect_uri": URI, "scope": ["read:orders"]}
    state = begin_authorization(parsed(), silent, 1000)
    assert state["state"] == "skipped" and state["reason"] == "downgrade"
    assert state["stages"] == ["parse", "challenge"]

    relaxed = begin_authorization(parsed(require_pkce=False), silent, 1000)
    assert relaxed["state"] == "challenged" and relaxed["method"] == "none"


def test_verifier_must_reproduce_the_challenge():
    state = verified()
    assert state["state"] == "verified" and state["stages"] == ["parse", "challenge", "verify"]
    assert state["code"] == challenged()["code"]

    wrong = exchange_verifier(challenged(), OTHER, 1000)
    assert wrong["state"] == "skipped" and wrong["reason"] == "verifier"


def test_code_binding_compares_target_and_client_exactly():
    assert bound()["state"] == "bound"

    widened = bind_code(verified(), record(redirect_uri=URI + "/x"))
    assert widened["state"] == "skipped" and widened["reason"] == "redirect"

    foreign = bind_code(verified(), record(client_id="client-9zzz"))
    assert foreign["state"] == "skipped" and foreign["reason"] == "client"


def test_redemption_is_single_use_and_time_bounded():
    assert consume_code(bound(), [], 1120)["state"] == "consumed"
    expired = consume_code(bound(), [], 1121)
    assert expired["state"] == "skipped" and expired["reason"] == "expired"

    replayed = consume_code(bound(), [challenged()["code"], "x" * 16], 1001)
    assert replayed["state"] == "skipped" and replayed["reason"] == "replay"

    spent = consume_code(bound(used=True), [], 1001)
    assert spent["state"] == "skipped" and spent["reason"] == "used"