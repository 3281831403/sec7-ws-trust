"""WS-Trust request parsing and token issuance.

The module covers a security token service: namespace aware parsing of a
request security token, scope and token type policy, key material rules,
lifetime evaluation and the issuance or renewal of a token that is serialised
back into a response security token.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from calendar import timegm
from xml.etree import ElementTree

WST = "http://docs.oasis-open.org/ws-sx/ws-trust/200512"
WSA = "http://www.w3.org/2005/08/addressing"
WSP = "http://schemas.xmlsoap.org/ws/2004/09/policy"
WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"

MIN_ENTROPY = 16
_SCOPE = re.compile(r"^(https?)://([^/]+)(/.*)?$", re.IGNORECASE)
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

STAGES = ("xml", "request", "scope", "token", "key", "lifetime", "emit")


class _Reject(ValueError):
    """ValueError carrying the pipeline stage and a stable reason name."""

    def __init__(self, stage, message=""):
        super().__init__(message or stage)
        self.stage = stage
        self.reason = stage


def _bad(stage, message=""):
    return _Reject(stage, message)


def _timestamp(text, label):
    if not isinstance(text, str) or not _TIMESTAMP.match(text):
        raise _bad("lifetime", f"{label} must be an UTC timestamp")
    try:
        return timegm(
            (
                int(text[0:4]),
                int(text[5:7]),
                int(text[8:10]),
                int(text[11:13]),
                int(text[14:16]),
                int(text[17:19]),
                0,
                0,
                0,
            )
        )
    except ValueError as exc:
        raise _bad("lifetime", f"{label} is not a real moment") from exc


def _format(epoch):
    import time

    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(epoch)))


def _child(element, namespace, name):
    return element.find(f"{{{namespace}}}{name}")


def _text_of(element, label, stage="request"):
    if element is None or not isinstance(element.text, str) or not element.text.strip():
        raise _bad(stage, f"{label} is missing")
    return element.text.strip()


def _normalise_scope(value):
    if not isinstance(value, str) or not value.strip():
        raise _bad("scope", "scope must be non empty text")
    text = value.strip()
    match = _SCOPE.match(text)
    if not match:
        raise _bad("scope", "scope must be an absolute url")
    scheme = match.group(1).lower()
    host = match.group(2).lower()
    path = (match.group(3) or "").rstrip("/")
    return scheme + "://" + host + path


def parse_rst(xml_text):
    """Parse a request security token into a mapping."""
    if not isinstance(xml_text, str) or not xml_text.strip():
        raise _bad("xml", "request must be non empty text")
    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError as exc:
        raise _bad("xml", "request is not well formed") from exc
    if not root.tag.endswith("RequestSecurityToken"):
        raise _bad("xml", "root must be a request security token")
    request_type = _text_of(_child(root, WST, "RequestType"), "request type")
    token_type = _text_of(_child(root, WST, "TokenType"), "token type")
    key_type = _text_of(_child(root, WST, "KeyType"), "key type", "key")
    if key_type not in (f"{WST}/Bearer", f"{WST}/ProofOfPossession"):
        raise _bad("key", "unsupported key type")
    applies = _child(root, WSP, "AppliesTo")
    if applies is None:
        raise _bad("scope", "applies to is missing")
    reference = _child(applies, WSA, "EndpointReference")
    address = _child(reference, WSA, "Address") if reference is not None else None
    scope = _text_of(address, "applies to address", "scope")
    lifetime_element = _child(root, WST, "Lifetime")
    if lifetime_element is None:
        raise _bad("lifetime", "lifetime is missing")
    created = _timestamp(_text_of(_child(lifetime_element, WSU, "Created"), "created", "lifetime"), "created")
    expires = _timestamp(_text_of(_child(lifetime_element, WSU, "Expires"), "expires", "lifetime"), "expires")
    if expires <= created:
        raise _bad("lifetime", "expiry must be after creation")
    entropy = None
    entropy_element = _child(root, WST, "Entropy")
    if entropy_element is not None:
        secret = _child(entropy_element, WST, "BinarySecret")
        encoded = _text_of(secret, "entropy secret", "key")
        try:
            entropy = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise _bad("key", "entropy is not base64") from exc
    return {
        "request_type": request_type,
        "token_type": token_type,
        "key_type": key_type,
        "scope": scope,
        "created": created,
        "expires": expires,
        "entropy": entropy,
    }


def check_applies_to(scope, allowed):
    """Check the requested scope against the authority allow list."""
    wanted = _normalise_scope(scope)
    if not isinstance(allowed, (list, tuple)) or not allowed:
        raise ValueError("allowed scopes must be a non empty sequence")
    for candidate in allowed:
        if wanted.startswith(_normalise_scope(candidate)):
            return wanted
    raise _bad("scope", "scope is not allowed")


def check_lifetime(created, expires, now, skew=0, max_lifetime=None):
    """Check a requested lifetime window against the clock and the maximum."""
    if isinstance(skew, bool) or not isinstance(skew, int) or skew < 0:
        raise ValueError("skew must be a non negative integer")
    if int(now) < created:
        raise _bad("lifetime", "the token would not be valid yet")
    if int(now) > expires:
        raise _bad("lifetime", "the requested window has already expired")
    if max_lifetime is not None and expires - created > max_lifetime:
        raise _bad("lifetime", "requested lifetime exceeds the maximum")
    return expires - created


def _fail(stage, reason):
    return {"ok": False, "reason": reason, "stage": stage, "token": None}


def issue_token(xml_text, policy, now):
    """Run the ordered issuance pipeline and return the response token."""
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    try:
        parsed = parse_rst(xml_text)
    except ValueError as exc:
        return _fail(getattr(exc, "stage", "xml"), getattr(exc, "reason", "malformed"))
    if not parsed["request_type"].endswith(("/Issue", "/Renew")):
        return _fail("request", "request type is not issue")
    try:
        scope = check_applies_to(parsed["scope"], policy.get("allowed_scopes"))
    except ValueError as exc:
        return _fail("scope", getattr(exc, "reason", "scope"))
    allowed_types = policy.get("allowed_token_types")
    if not isinstance(allowed_types, (list, tuple)) or not allowed_types:
        return _fail("token", "token type is not allowed")
    bearer = parsed["key_type"].endswith("/Bearer")
    if bearer:
        if parsed["entropy"] is not None and len(parsed["entropy"]) > 4096:
            return _fail("key", "bearer tokens must not carry entropy")
    else:
        if parsed["entropy"] is None:
            return _fail("key", "proof tokens must carry entropy")
    try:
        check_lifetime(
            parsed["created"],
            parsed["expires"],
            now,
            int(policy.get("skew", 0)),
            policy.get("max_lifetime"),
        )
    except ValueError as exc:
        return _fail("lifetime", getattr(exc, "reason", "lifetime"))
    material = "|".join(
        [
            str(policy.get("issuer", "")),
            scope,
            parsed["token_type"],
            parsed["key_type"],
            str(parsed["expires"]),
        ]
    )
    token = "issued." + hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]
    return {
        "ok": True,
        "reason": None,
        "stage": "emit",
        "token": token,
        "scope": scope,
        "token_type": parsed["token_type"],
        "key_type": parsed["key_type"],
        "created": parsed["created"],
        "expires": parsed["expires"],
    }


def renew_token(previous, xml_text, policy, now):
    """Renew a previously issued token with the same scope and key type."""
    if not isinstance(previous, dict) or previous.get("ok") is not True:
        raise ValueError("previous result must be a successful issuance")
    try:
        parsed = parse_rst(xml_text)
    except ValueError as exc:
        return _fail(getattr(exc, "stage", "xml"), getattr(exc, "reason", "malformed"))
    if not parsed["request_type"].endswith("/Renew"):
        return _fail("request", "request type is not renew")
    try:
        scope = check_applies_to(parsed["scope"], policy.get("allowed_scopes"))
    except ValueError as exc:
        return _fail("scope", getattr(exc, "reason", "scope"))
    if not scope.startswith(previous["scope"]):
        return _fail("request", "renewal must keep the scope")
    if parsed["key_type"] != previous["key_type"]:
        return _fail("key", "renewal must keep the key type")
    renewed = issue_token(xml_text.replace("/Renew", "/Issue"), policy, now)
    if not renewed["ok"]:
        return renewed
    return renewed


def serialize_rstr(result):
    """Serialise an issuance result as a response security token."""
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise ValueError("only a successful result can be serialised")
    root = ElementTree.Element(f"{{{WST}}}RequestSecurityTokenResponse")
    root.set("Version", "1.0")
    lifetime = ElementTree.SubElement(root, f"{{{WST}}}Lifetime")
    ElementTree.SubElement(lifetime, f"{{{WSU}}}Created").text = _format(result["created"])
    ElementTree.SubElement(lifetime, f"{{{WSU}}}Expires").text = _format(result["expires"])
    ElementTree.SubElement(root, f"{{{WST}}}RequestedSecurityToken").text = result["token"]
    ElementTree.SubElement(root, f"{{{WST}}}KeyType").text = result["key_type"]
    ElementTree.SubElement(root, f"{{{WSP}}}AppliesTo").text = result["scope"]
    return ElementTree.tostring(root, encoding="unicode")