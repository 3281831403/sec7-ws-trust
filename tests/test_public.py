"""Public smoke tests for WS-Trust issuance."""

from __future__ import annotations

import base64
import time

import pytest

from wstrust import (
    WSA,
    WSP,
    WST,
    WSU,
    check_applies_to,
    check_lifetime,
    issue_token,
    parse_rst,
    renew_token,
    serialize_rstr,
)

NOW = 1_700_000_000
JWT = "urn:ietf:params:oauth:token-type:jwt"
SCOPE = "https://api.example/orders"
POLICY = {
    "allowed_scopes": [SCOPE],
    "allowed_token_types": [JWT],
    "issuer": "https://sts.example",
    "max_lifetime": 3600,
    "skew": 60,
}


def stamp(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def rst_xml(
    *,
    request_type="Issue",
    token_type=JWT,
    key_type="Bearer",
    scope=SCOPE,
    created=None,
    expires=None,
    entropy=None,
    namespace=WST,
):
    entropy_xml = ""
    if entropy is not None:
        secret = base64.b64encode(entropy).decode()
        entropy_xml = f"<wst:Entropy><wst:BinarySecret>{secret}</wst:BinarySecret></wst:Entropy>"
    return f"""<wst:RequestSecurityToken xmlns:wst="{namespace}" xmlns:wsp="{WSP}"
        xmlns:wsa="{WSA}" xmlns:wsu="{WSU}">
      <wst:RequestType>{WST}/{request_type}</wst:RequestType>
      <wst:TokenType>{token_type}</wst:TokenType>
      <wst:KeyType>{WST}/{key_type}</wst:KeyType>
      <wsp:AppliesTo><wsa:EndpointReference><wsa:Address>{scope}</wsa:Address>
      </wsa:EndpointReference></wsp:AppliesTo>
      <wst:Lifetime><wsu:Created>{stamp(NOW if created is None else created)}</wsu:Created>
      <wsu:Expires>{stamp(NOW + 300 if expires is None else expires)}</wsu:Expires></wst:Lifetime>
      {entropy_xml}
    </wst:RequestSecurityToken>"""


def test_request_security_token_is_parsed_with_namespaces():
    parsed = parse_rst(rst_xml())

    assert parsed["request_type"] == WST + "/Issue"
    assert parsed["token_type"] == JWT
    assert parsed["key_type"] == WST + "/Bearer"
    assert parsed["scope"] == SCOPE
    assert parsed["expires"] - parsed["created"] == 300
    assert parsed["entropy"] is None

    with pytest.raises(ValueError) as foreign:
        parse_rst(rst_xml(namespace="urn:example:not-ws-trust"))
    assert getattr(foreign.value, "stage", None) == "xml"
    with pytest.raises(ValueError):
        parse_rst("<broken")
    with pytest.raises(ValueError):
        parse_rst("")


def test_issuance_keeps_the_scope_and_serialises_the_token():
    result = issue_token(rst_xml(), POLICY, NOW)

    assert result["ok"] is True
    assert result["stage"] == "emit"
    assert result["scope"] == SCOPE
    assert result["token"].startswith("issued.")

    document = serialize_rstr(result)
    assert 'TokenType="' + JWT + '"' in document
    assert result["token"] in document
    assert "RequestSecurityTokenResponse" in document

    with pytest.raises(ValueError):
        serialize_rstr({"ok": False})

    assert check_applies_to("HTTPS://API.EXAMPLE/orders/", POLICY["allowed_scopes"]) == SCOPE
    refused = issue_token(rst_xml(scope="https://api.example/orders/9"), POLICY, NOW)
    assert refused["ok"] is False
    assert refused["reason"] == "scope"


def test_key_material_rules_for_bearer_and_proof_tokens():
    assert issue_token(rst_xml(), POLICY, NOW)["ok"] is True

    extra = issue_token(rst_xml(entropy=b"x" * 32), POLICY, NOW)
    assert extra["ok"] is False
    assert extra["stage"] == "key"

    proof = issue_token(
        rst_xml(key_type="ProofOfPossession", entropy=b"0123456789abcdef"), POLICY, NOW
    )
    assert proof["ok"] is True
    assert proof["key_type"].endswith("/ProofOfPossession")

    short = issue_token(rst_xml(key_type="ProofOfPossession", entropy=b"short"), POLICY, NOW)
    assert short["ok"] is False
    assert short["stage"] == "key"

    missing = issue_token(rst_xml(key_type="ProofOfPossession"), POLICY, NOW)
    assert missing["ok"] is False


def test_lifetime_uses_the_configured_skew():
    assert issue_token(rst_xml(created=NOW - 30), POLICY, NOW)["ok"] is True
    assert issue_token(rst_xml(created=NOW + 30), POLICY, NOW)["ok"] is True
    assert issue_token(rst_xml(created=NOW + 120), POLICY, NOW)["stage"] == "lifetime"
    assert issue_token(rst_xml(expires=NOW - 120), POLICY, NOW)["stage"] == "lifetime"

    assert check_lifetime(NOW - 10, NOW + 10, NOW, skew=60, max_lifetime=3600) == 20
    with pytest.raises(ValueError):
        check_lifetime(NOW, NOW + 7200, NOW, max_lifetime=3600)
    with pytest.raises(ValueError):
        check_lifetime(NOW, NOW + 10, NOW, skew=-1)


def test_renewal_keeps_the_scope_and_needs_a_live_token():
    issued = issue_token(rst_xml(), POLICY, NOW)
    renewed = renew_token(issued, rst_xml(request_type="Renew"), POLICY, NOW + 10)

    assert renewed["ok"] is True
    assert renewed["scope"] == issued["scope"]

    widened = renew_token(issued, rst_xml(request_type="Renew", scope=SCOPE + "/9"), POLICY, NOW + 10)
    assert widened["ok"] is False

    late = renew_token(issued, rst_xml(request_type="Renew"), POLICY, NOW + 4000)
    assert late["ok"] is False
    assert late["stage"] == "lifetime"

    wrong_type = renew_token(
        issued, rst_xml(request_type="Renew", key_type="ProofOfPossession", entropy=b"y" * 32), POLICY, NOW
    )
    assert wrong_type["ok"] is False