#!/usr/bin/env python3
"""Independent stdlib-only verifier for Omni Evidence Packs (evidenceVersion 1 and 2).

This is a *second-language implementation* of the Evidence Pack verification rules
defined by the omni-receipt TypeScript reference implementation and the Round-2
upgrade contract. It was written from the specification by the same author as the
TypeScript code; it is a cross-language consistency check, NOT a third-party audit.

Only the Python standard library is used (hashlib, hmac-free public-key checks,
json, base64, argparse, datetime, re). Ed25519 (RFC 8032) and ECDSA P-256
(IEEE-P1363 r||s over SHA-256) verification are implemented here from the
published algorithms; RSA PKCS#1 v1.5 SHA-256 verification is implemented for
RFC 3161 timestamp tokens. No network access, no external packages, no runtime
import of the TypeScript implementation or of agent-supply's ed25519 module.

See README.md in this directory for what is and is not verified, the CLI and the
honest trust model. The contract is authoritative; error-code strings mirror the
TypeScript evidence verifier where a code is shared.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import datetime
import hashlib
import json
import math
import re
import sys
import time
from decimal import Decimal

VERIFIER_NAME = "python-stdlib"
VERIFIER_VERSION = "1.0.0"
SUPPORTED_EVIDENCE_VERSIONS = (1, 2)

GUARD_GENESIS_HASH = "0" * 64
SUPPLY_ATTESTATION_KIND = "agent-supply.skill-audit"
RECEIPT_SIGNATURE_PREFIX = "omni-receipt-v1:receipt:"
APPROVAL_SIGNATURE_PREFIX = "omni-receipt-v1:approval:"
SUPPLY_SIGNATURE_PREFIX = "agent-supply-v1:attestation:"
GUARD_ANCHOR_SIGNATURE_PREFIX = "omni-receipt-v1:guard-anchor:"
EVIDENCE_WITNESS_SIGNATURE_PREFIX = "omni-receipt-v1:evidence-witness:"

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
CANONICAL_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")

ACTOR_TYPES = ("agent", "human", "service")
RISK_LEVELS = ("low", "medium", "high", "unknown")
REVERSIBILITIES = ("reversible", "compensable", "irreversible", "unknown")
DECISIONS = ("approved", "auto-approved", "denied", "not-required")
OUTCOME_STATUSES = ("succeeded", "failed", "blocked", "cancelled")
FINDING_SEVERITIES = ("error", "warning", "info")

# Evidence Pack members -----------------------------------------------------------------
PACK_KEYS_V1 = ("evidenceVersion", "evidenceId", "supply", "guard", "receipt")
PACK_KEYS_V2 = ("evidenceVersion", "evidenceId", "supply", "guard", "receipt", "witnesses", "timestamp")
SUPPLY_KEYS_V1 = ("attestationVersion", "kind", "issuedAt", "skill", "verdict", "summary", "findings", "attestationDigest")
SUPPLY_KEYS_V2 = SUPPLY_KEYS_V1 + ("signature",)
SKILL_KEYS = ("name", "version", "files")
SKILL_FILE_KEYS = ("path", "sha256")
SUMMARY_KEYS = ("errors", "warnings", "info")
FINDING_KEYS = ("severity", "code", "message", "field")
GUARD_KEYS_V1 = ("audit", "root")
GUARD_KEYS_V2 = ("audit", "root", "anchor")

# Guard audit event members. The first 14 are the core hashed members (always present
# in the hashed object; a missing one makes the event un-hashable, exactly as in the
# omni-receipt / omni-guard canonicalizer). The next 6 are optional strings that
# default to "" in the hashed object. `evidenceId` is hashed only when present.
GUARD_EVENT_CORE_KEYS = (
    "seq", "prevHash", "ts", "type", "actor", "agent", "action", "service", "resource",
    "riskLevel", "verdict", "result", "paramsMasked", "reasonKeys",
)
GUARD_EVENT_OPTIONAL_STRING_KEYS = ("requestId", "errorCode", "approvalId", "approver", "fingerprint", "note")
GUARD_EVENT_KEYS_V2 = ("id",) + GUARD_EVENT_CORE_KEYS + GUARD_EVENT_OPTIONAL_STRING_KEYS + ("hash", "evidenceId")
GUARD_EVENT_KEYS_V2_SET = frozenset(GUARD_EVENT_KEYS_V2)

GUARD_ANCHOR_KEYS = frozenset(("anchorVersion", "auditRoot", "chainLength", "issuedAt", "signer", "signature"))
GUARD_ANCHOR_SIGNER_KEYS = frozenset(("keyId", "id", "name"))
WITNESS_KEYS = frozenset((
    "evidenceWitnessVersion", "kind", "evidenceId", "supplyDigest", "guardRoot", "receiptDigest",
    "issuedAt", "witness", "signature",
))
WITNESS_SIGNER_KEYS = frozenset(("keyId", "id", "name"))
SUPPLY_SIGNATURE_KEYS = frozenset(("alg", "keyId", "value"))
ENVELOPE_SIGNATURE_KEYS = frozenset(("alg", "value"))

# Timestamp (RFC 3161) ------------------------------------------------------------------
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_ATTR_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_ATTR_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2"
OID_RSA_SHA256 = "1.2.840.113549.1.1.11"
MAX_TIMESTAMP_TOKEN_BYTES = 1024 * 1024


# ======================================================================================
# Errors
# ======================================================================================
class CanonicalJsonError(ValueError):
    """Value is not unambiguous JSON data that can be canonicalised."""


class JsonInputError(ValueError):
    """Input text is not acceptable JSON (syntax error, duplicate key, NaN/Infinity)."""


class DerError(ValueError):
    """Malformed DER."""


class KeyFileError(ValueError):
    """A CLI key/JSON file could not be read or parsed (usage error, exit 2)."""


# ======================================================================================
# Canonical JSON (same bytes as omni-receipt's canonicalJson over JSON data)
# ======================================================================================
def _encode_string(value):
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise CanonicalJsonError("string contains a lone surrogate (not UTF-8 encodable JSON data)")
    return json.dumps(value, ensure_ascii=False)


def _encode_number(value):
    if isinstance(value, bool):  # pragma: no cover - handled by caller
        raise CanonicalJsonError("boolean is not a number")
    if isinstance(value, int):
        # JavaScript numbers are IEEE-754 doubles: integers outside the safe range
        # cannot appear in canonical JSON produced by the reference implementation.
        if abs(value) > 9007199254740991:
            raise CanonicalJsonError("integer outside the JavaScript safe-integer range")
        return str(value)
    if not math.isfinite(value):
        raise CanonicalJsonError("non-finite number")
    if value == 0:
        return "0"
    # ECMAScript Number::toString over the shortest round-trip digits (Python repr).
    negative = value < 0
    dec = Decimal(repr(abs(value)))
    sign_digits, digits, exponent = dec.as_tuple()
    text = "".join(str(d) for d in digits)
    stripped = text.rstrip("0")
    exponent += len(text) - len(stripped)
    digits = stripped
    k = len(digits)
    n = k + exponent
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        out = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return ("-" if negative else "") + out


def canonical_json(value):
    """Canonical JSON: sorted keys (UTF-16 code-unit order, as JavaScript), no whitespace."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _encode_string(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _encode_number(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalJsonError("object key is not a string")
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_encode_string(k) + ":" + canonical_json(v) for k, v in items) + "}"
    raise CanonicalJsonError("unsupported value of type %s" % type(value).__name__)


def sha256_hex_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def fingerprint(value):
    return sha256_hex_text(canonical_json(value))


def params_fingerprint(params):
    return fingerprint(params)


# ======================================================================================
# JSON input
# ======================================================================================
def _reject_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise JsonInputError("duplicate object key %r" % (key,))
        out[key] = value
    return out


def _reject_constant(token):
    raise JsonInputError("invalid JSON constant %r" % (token,))


def parse_json_text(text):
    """Parse JSON, rejecting duplicate keys and NaN/Infinity (fail closed)."""
    if not isinstance(text, str):
        raise JsonInputError("JSON input must be text")
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)
    except JsonInputError:
        raise
    except (ValueError, RecursionError) as exc:
        raise JsonInputError("invalid JSON: %s" % (exc,))


def try_fingerprint(value):
    try:
        return fingerprint(value)
    except CanonicalJsonError:
        return None


# ======================================================================================
# Small helpers
# ======================================================================================
def is_record(value):
    return isinstance(value, dict)


def is_nonempty_string(value):
    return isinstance(value, str) and len(value) > 0


def is_sha256_hex(value):
    return isinstance(value, str) and SHA256_HEX_RE.match(value) is not None


def is_nonnegative_integer(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def is_canonical_timestamp(value):
    """True only for the canonical UTC form produced by Date#toISOString()."""
    if not isinstance(value, str) or CANONICAL_TS_RE.match(value) is None:
        return False
    try:
        parsed = _parse_canonical_ms(value)
    except ValueError:
        return False
    return _ms_to_canonical(parsed) == value


def _parse_canonical_ms(value):
    """Milliseconds since epoch for a canonical timestamp (raises ValueError)."""
    try:
        dt = datetime.datetime(
            int(value[0:4]), int(value[5:7]), int(value[8:10]),
            int(value[11:13]), int(value[14:16]), int(value[17:19]),
            int(value[20:23]) * 1000, tzinfo=datetime.timezone.utc,
        )
    except (ValueError, IndexError):
        raise ValueError("invalid canonical timestamp")
    delta = dt - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000


def _ms_to_canonical(ms):
    dt = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(milliseconds=ms)
    return "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ" % (
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, dt.microsecond // 1000,
    )


def canonical_timestamp_to_ms(value):
    """Milliseconds for a canonical timestamp, or None when not canonical."""
    if not is_canonical_timestamp(value):
        return None
    try:
        return _parse_canonical_ms(value)
    except ValueError:
        return None


def parse_now_input(value):
    """Parse a CLI --now value (ISO-8601 string or epoch milliseconds) into epoch ms."""
    if value is None:
        return int(time.time() * 1000)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if not math.isfinite(value):
            raise ValueError("now must be finite")
        return int(value)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("now must be a non-empty ISO-8601 string or epoch milliseconds")
    text = value.strip()
    if CANONICAL_TS_RE.match(text):
        return _parse_canonical_ms(text)
    candidate = text
    if candidate.endswith("Z") or candidate.endswith("z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(candidate)
    except ValueError:
        raise ValueError("now is not a parseable ISO-8601 time: %r" % (value,))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    delta = dt - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000


# ======================================================================================
# Strict base64 / base64url
# ======================================================================================
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")


def b64url_decode_strict(value):
    """Decode unpadded base64url, rejecting padding and non-canonical trailing bits."""
    if not isinstance(value, str) or _B64URL_RE.match(value) is None:
        return None
    if len(value) % 4 == 1:
        return None
    padded = value + "=" * ((4 - len(value) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError):
        return None
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != value:
        return None
    return raw


def b64url_encode(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64_standard_decode_strict(value):
    """Decode standard base64 (padding allowed/required as canonical), reject junk."""
    if not isinstance(value, str) or value == "":
        return None
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return None
    if base64.b64encode(raw).decode("ascii") != value:
        return None
    return raw


# ======================================================================================
# ECDSA P-256 (public-key verification, IEEE-P1363 r||s over SHA-256)
# ======================================================================================
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def _p256_jac_double(p):
    x1, y1, z1 = p
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    p = P256_P
    yy = (y1 * y1) % p
    s = (4 * x1 * yy) % p
    zz = (z1 * z1) % p
    m = (3 * x1 * x1 + P256_A * zz * zz) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * yy * yy) % p
    z3 = (2 * y1 * z1) % p
    return (x3, y3, z3)


def _p256_jac_add(p1, p2):
    if p1[2] == 0:
        return p2
    if p2[2] == 0:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    p = P256_P
    z1z1 = (z1 * z1) % p
    z2z2 = (z2 * z2) % p
    u1 = (x1 * z2z2) % p
    u2 = (x2 * z1z1) % p
    s1 = (y1 * z2 * z2z2) % p
    s2 = (y2 * z1 * z1z1) % p
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _p256_jac_double(p1)
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    hh = (h * h) % p
    hhh = (h * hh) % p
    u1hh = (u1 * hh) % p
    x3 = (r * r - hhh - 2 * u1hh) % p
    y3 = (r * (u1hh - x3) - s1 * hhh) % p
    z3 = (h * z1 * z2) % p
    return (x3, y3, z3)


def _p256_scalar_mult(k, point):
    """Multiply an affine point by a scalar using Jacobian coordinates."""
    if k == 0:
        return (0, 1, 0)
    k %= P256_N
    result = (0, 1, 0)
    addend = (point[0] % P256_P, point[1] % P256_P, 1)
    while k:
        if k & 1:
            result = _p256_jac_add(result, addend)
        addend = _p256_jac_double(addend)
        k >>= 1
    return result


def p256_public_key_valid(x, y):
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    return (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P == 0


def p256_verify(pub_x, pub_y, message, signature):
    """Verify an IEEE-P1363 r||s (64-byte) ECDSA P-256 SHA-256 signature. Never raises."""
    try:
        if not isinstance(message, (bytes, bytearray)) or not isinstance(signature, (bytes, bytearray)):
            return False
        if len(signature) != 64:
            return False
        if not isinstance(pub_x, int) or not isinstance(pub_y, int) or not p256_public_key_valid(pub_x, pub_y):
            return False
        r = int.from_bytes(signature[0:32], "big")
        s = int.from_bytes(signature[32:64], "big")
        if not (1 <= r < P256_N and 1 <= s < P256_N):
            return False
        z = int.from_bytes(hashlib.sha256(bytes(message)).digest(), "big")
        w = pow(s, P256_N - 2, P256_N)
        u1 = (z * w) % P256_N
        u2 = (r * w) % P256_N
        point = _p256_jac_add(
            _p256_scalar_mult(u1, (P256_GX, P256_GY)),
            _p256_scalar_mult(u2, (pub_x, pub_y)),
        )
        if point[2] == 0:
            return False
        zinv = pow(point[2], P256_P - 2, P256_P)
        x = (point[0] * zinv * zinv) % P256_P
        return x % P256_N == r
    except Exception:  # pragma: no cover - defensive, verification never raises
        return False


# ======================================================================================
# Ed25519 (RFC 8032 verification, plus small-order rejection like the reference impl)
# ======================================================================================
ED_P = 2 ** 255 - 19
ED_L = 2 ** 252 + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, ED_P - 2, ED_P)) % ED_P
ED_I = pow(2, (ED_P - 1) // 4, ED_P)
ED_IDENTITY = (0, 1, 1, 0)


def _ed_x_recover(y):
    p = ED_P
    xx = ((y * y - 1) * pow(ED_D * y * y + 1, p - 2, p)) % p
    x = pow(xx, (p + 3) // 8, p)
    if (x * x - xx) % p != 0:
        x = (x * ED_I) % p
    if (x * x - xx) % p != 0:
        return None
    return x


def _ed_decode_point(encoded):
    """Decode a compressed Edwards point; returns extended coordinates or None."""
    if not isinstance(encoded, (bytes, bytearray)) or len(encoded) != 32:
        return None
    value = int.from_bytes(encoded, "little")
    sign = (value >> 255) & 1
    y = value & ((1 << 255) - 1)
    if y >= ED_P:
        return None
    x = _ed_x_recover(y)
    if x is None:
        return None
    if (x & 1) != sign:
        x = ED_P - x
    if x >= ED_P:
        return None
    if (-x * x + y * y - 1 - ED_D * x * x * y * y) % ED_P != 0:
        return None
    return (x, y, 1, (x * y) % ED_P)


def _ed_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    p = ED_P
    a = ((y1 - x1) * (y2 - x2)) % p
    b = ((y1 + x1) * (y2 + x2)) % p
    c = (2 * t1 * t2 * ED_D) % p
    d = (2 * z1 * z2) % p
    e = (b - a) % p
    f = (d - c) % p
    g = (d + c) % p
    h = (b + a) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed_double(pt):
    x1, y1, z1, _ = pt
    p = ED_P
    a = (x1 * x1) % p
    b = (y1 * y1) % p
    c = (2 * z1 * z1) % p
    h = (a + b) % p
    e = (h - (x1 + y1) * (x1 + y1)) % p
    g = (a - b) % p
    f = (c + g) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed_scalar_mult(pt, scalar):
    result = ED_IDENTITY
    addend = pt
    while scalar:
        if scalar & 1:
            result = _ed_add(result, addend)
        addend = _ed_double(addend)
        scalar >>= 1
    return result


def _ed_point_equal(p1, p2):
    p = ED_P
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % p == 0 and (y1 * z2 - y2 * z1) % p == 0


def _ed_is_small_order(pt):
    return _ed_point_equal(_ed_scalar_mult(pt, 8), ED_IDENTITY)


_ED_BASE = None


def _ed_base_point():
    global _ED_BASE
    if _ED_BASE is None:
        # y = 4/5 mod p, x positive (even); standard base point.
        y = (4 * pow(5, ED_P - 2, ED_P)) % ED_P
        x = _ed_x_recover(y)
        if x is None:  # pragma: no cover
            raise RuntimeError("Ed25519 base point invalid")
        if x & 1:
            x = ED_P - x
        _ED_BASE = (x, y, 1, (x * y) % ED_P)
    return _ED_BASE


def ed25519_verify(public_key, message, signature):
    """Verify an Ed25519 signature (RFC 8032). Mirrors agent-supply's reference rules."""
    try:
        if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
            return False
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
            return False
        if not isinstance(message, (bytes, bytearray)):
            return False
        public_point = _ed_decode_point(public_key)
        nonce_point = _ed_decode_point(signature[:32])
        if public_point is None or nonce_point is None:
            return False
        response = int.from_bytes(signature[32:], "little")
        if response >= ED_L:
            return False
        if _ed_is_small_order(public_point) or _ed_is_small_order(nonce_point):
            return False
        challenge = int.from_bytes(
            hashlib.sha512(bytes(signature[:32]) + bytes(public_key) + bytes(message)).digest(), "little"
        ) % ED_L
        left = _ed_scalar_mult(_ed_base_point(), response)
        right = _ed_add(nonce_point, _ed_scalar_mult(public_point, challenge))
        return _ed_point_equal(left, right)
    except Exception:  # pragma: no cover - defensive, verification never raises
        return False


# ======================================================================================
# RSA PKCS#1 v1.5 SHA-256 verification (for RFC 3161 tokens)
# ======================================================================================
RSA_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def rsa_pkcs1_v15_sha256_verify(n, e, message, signature):
    """Verify RSASSA-PKCS1-v1_5 with SHA-256. Never raises."""
    try:
        if not isinstance(message, (bytes, bytearray)) or not isinstance(signature, (bytes, bytearray)):
            return False
        if not isinstance(n, int) or not isinstance(e, int) or n <= 0 or e < 3:
            return False
        k = (n.bit_length() + 7) // 8
        if k < 256:  # refuse implausibly small RSA moduli (< 2048 bits)
            return False
        if len(signature) != k:
            return False
        if e % 2 == 0:
            return False
        s = int.from_bytes(signature, "big")
        if s >= n:
            return False
        m = pow(s, e, n)
        em = m.to_bytes(k, "big")
        digest_info = RSA_SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(bytes(message)).digest()
        padding_len = k - len(digest_info) - 3
        if padding_len < 8:
            return False
        expected = b"\x00\x01" + b"\xff" * padding_len + b"\x00" + digest_info
        return em == expected
    except Exception:  # pragma: no cover
        return False


# ======================================================================================
# Pinned public keys and key-file loading
# ======================================================================================
def parse_public_key(candidate):
    """Validate a public JWK into an internal key record. Returns a record with `problem` set
    when the key is unusable (never raises for malformed JWK shapes)."""
    problem = None
    if not isinstance(candidate, dict):
        return {"kind": None, "problem": "public key must be a JSON object (JWK)"}
    if "d" in candidate:
        return {"kind": None, "problem": "public key JWK contains private key material (d); pass a public key only"}
    kty = candidate.get("kty")
    if kty == "EC":
        x_raw = b64url_decode_strict(candidate.get("x"))
        y_raw = b64url_decode_strict(candidate.get("y"))
        if candidate.get("crv") != "P-256":
            problem = "EC JWK crv must be P-256"
        elif x_raw is None or len(x_raw) != 32:
            problem = "EC JWK x must be unpadded base64url of 32 bytes"
        elif y_raw is None or len(y_raw) != 32:
            problem = "EC JWK y must be unpadded base64url of 32 bytes"
        else:
            x = int.from_bytes(x_raw, "big")
            y = int.from_bytes(y_raw, "big")
            if not p256_public_key_valid(x, y):
                problem = "EC JWK point is not on the P-256 curve"
            else:
                x_s = b64url_encode(x_raw)
                y_s = b64url_encode(y_raw)
                material = sha256_hex_text(canonical_json({"crv": "P-256", "kty": "EC", "x": x_s, "y": y_s}))
                return {
                    "kind": "p256", "problem": None, "x": x, "y": y,
                    "jwk": {"kty": "EC", "crv": "P-256", "x": x_s, "y": y_s},
                    "material": material,
                }
        return {"kind": None, "problem": problem}
    if kty == "OKP":
        x_raw = b64url_decode_strict(candidate.get("x"))
        if candidate.get("crv") != "Ed25519":
            problem = "OKP JWK crv must be Ed25519"
        elif x_raw is None or len(x_raw) != 32:
            problem = "Ed25519 JWK x must be unpadded base64url of 32 bytes"
        elif _ed_decode_point(x_raw) is None:
            problem = "Ed25519 JWK x is not a valid curve point"
        else:
            x_s = b64url_encode(x_raw)
            material = sha256_hex_text(canonical_json({"crv": "Ed25519", "kty": "OKP", "x": x_s}))
            return {
                "kind": "ed25519", "problem": None, "pub": x_raw,
                "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x_s}, "material": material,
            }
        return {"kind": None, "problem": problem}
    if kty == "RSA":
        n_raw = b64url_decode_strict(candidate.get("n"))
        e_raw = b64url_decode_strict(candidate.get("e"))
        if n_raw is None or len(n_raw) == 0:
            problem = "RSA JWK n must be non-empty unpadded base64url"
        elif e_raw is None or len(e_raw) == 0 or len(e_raw) > 8:
            problem = "RSA JWK e must be unpadded base64url"
        else:
            n = int.from_bytes(n_raw, "big")
            e = int.from_bytes(e_raw, "big")
            if n.bit_length() < 2048:
                problem = "RSA JWK modulus must be at least 2048 bits"
            elif e < 3 or e % 2 == 0:
                problem = "RSA JWK e must be an odd integer >= 3"
            else:
                material = sha256_hex_text(canonical_json(
                    {"e": b64url_encode(e_raw), "kty": "RSA", "n": b64url_encode(n_raw)}))
                return {
                    "kind": "rsa", "problem": None, "n": n, "e": e,
                    "jwk": {"kty": "RSA", "n": b64url_encode(n_raw), "e": b64url_encode(e_raw)},
                    "material": material,
                }
        return {"kind": None, "problem": problem}
    return {"kind": None, "problem": "unsupported JWK kty (expected EC P-256, OKP Ed25519 or RSA)"}


def extract_key_candidate(obj, path):
    """Pick the public JWK out of a key file/wrapper. Raises KeyFileError (usage error)."""
    if not isinstance(obj, dict):
        raise KeyFileError("%s: key file must contain a JSON object" % (path,))
    if any(k in obj for k in ("private_key", "privateKeyJwk", "seed", "privateKey")):
        raise KeyFileError("%s: key file contains private key material; pass a public key file or wrapper" % (path,))
    for name in ("publicKeyJwk", "public_key_jwk", "jwk"):
        value = obj.get(name)
        if isinstance(value, dict):
            return value
    if isinstance(obj.get("public_key"), str):
        # agent-supply public key file: {"type":"agent-supply-public-key",...,"public_key":"<b64url>"}
        return {"kty": "OKP", "crv": "Ed25519", "x": obj["public_key"]}
    if "kty" in obj:
        return obj
    raise KeyFileError("%s: no public key found (expected a publicKeyJwk wrapper, a raw JWK, or an agent-supply public key file)" % (path,))


def load_key_file(path):
    """Read a key file and return the parsed key record. Raises KeyFileError (exit 2)."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        raise KeyFileError("cannot read key file %s: %s" % (path, exc))
    try:
        obj = parse_json_text(text)
    except JsonInputError as exc:
        raise KeyFileError("%s: %s" % (path, exc))
    candidate = extract_key_candidate(obj, path)
    return parse_public_key(candidate)


def load_pack_file(path):
    """Read the pack JSON file. Raises KeyFileError (exit 2) for IO/JSON errors."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        raise KeyFileError("cannot read evidence pack %s: %s" % (path, exc))
    try:
        return parse_json_text(text)
    except JsonInputError as exc:
        raise KeyFileError("%s: %s" % (path, exc))


# ======================================================================================
# Issues accumulator
# ======================================================================================
class Issues:
    def __init__(self):
        self.errors = []

    def add(self, code, message, path=None):
        item = {"code": code, "message": message}
        if path is not None:
            item["path"] = path
        self.errors.append(item)

    def codes(self):
        return [item["code"] for item in self.errors]


def _num_eq(value, expected):
    """JavaScript-style numeric equality for version/seq numbers (excludes booleans)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return value == expected


# ======================================================================================
# Supply attestation
# ======================================================================================
def verify_supply(supply, require_verdict, evidence_version, issues):
    """Structure + digest recomputation + verdict rule. Returns (ok, attestationDigest or None)."""
    if not isinstance(supply, dict):
        issues.add("supply-invalid", "supply must be an object (agent-supply Supply Attestation)", "supply")
        return False, None
    ok = True

    def bad(message, path):
        nonlocal ok
        ok = False
        issues.add("supply-invalid", message, "supply." + path)

    allowed = SUPPLY_KEYS_V2 if evidence_version == 2 else SUPPLY_KEYS_V1
    for key in supply:
        if key not in allowed:
            bad('unknown member "%s"' % (key,), key)

    if not _num_eq(supply.get("attestationVersion"), 1):
        bad("attestationVersion must be 1", "attestationVersion")
    if supply.get("kind") != SUPPLY_ATTESTATION_KIND:
        bad('kind must be "%s"' % SUPPLY_ATTESTATION_KIND, "kind")
    if not is_canonical_timestamp(supply.get("issuedAt")):
        bad("issuedAt must be a canonical UTC timestamp (Date#toISOString)", "issuedAt")

    skill = supply.get("skill")
    if not isinstance(skill, dict):
        bad("skill must be an object", "skill")
    else:
        for key in skill:
            if key not in SKILL_KEYS:
                bad('unknown member "%s"' % (key,), "skill." + key)
        if not is_nonempty_string(skill.get("name")):
            bad("skill.name must be a non-empty string", "skill.name")
        if not is_nonempty_string(skill.get("version")):
            bad("skill.version must be a non-empty string", "skill.version")
        files = skill.get("files")
        if not isinstance(files, list):
            bad("skill.files must be an array", "skill.files")
        else:
            for index, entry in enumerate(files):
                base = "skill.files[%d]" % index
                if not isinstance(entry, dict):
                    bad("file entry must be an object", base)
                    continue
                for key in entry:
                    if key not in SKILL_FILE_KEYS:
                        bad('unknown member "%s"' % (key,), base + "." + key)
                if not is_nonempty_string(entry.get("path")):
                    bad("file path must be a non-empty string", base + ".path")
                if not is_sha256_hex(entry.get("sha256")):
                    bad("file sha256 must be 64 lowercase hex characters", base + ".sha256")

    verdict = supply.get("verdict")
    verdict_valid = verdict in ("pass", "fail")
    if not verdict_valid:
        bad('verdict must be "pass" or "fail"', "verdict")

    summary = supply.get("summary")
    if not isinstance(summary, dict):
        bad("summary must be an object with errors, warnings and info counts", "summary")
    else:
        for key in summary:
            if key not in SUMMARY_KEYS:
                bad('unknown member "%s"' % (key,), "summary." + key)
        for key in SUMMARY_KEYS:
            if not is_nonnegative_integer(summary.get(key)):
                bad("summary.%s must be a non-negative integer" % key, "summary." + key)

    findings = supply.get("findings")
    if not isinstance(findings, list):
        bad("findings must be an array", "findings")
    else:
        for index, finding in enumerate(findings):
            base = "findings[%d]" % index
            if not isinstance(finding, dict):
                bad("finding must be an object", base)
                continue
            for key in finding:
                if key not in FINDING_KEYS:
                    bad('unknown member "%s"' % (key,), base + "." + key)
            if finding.get("severity") not in FINDING_SEVERITIES:
                bad("finding severity must be one of %s" % ", ".join(FINDING_SEVERITIES), base + ".severity")
            if not is_nonempty_string(finding.get("code")):
                bad("finding code must be a non-empty string", base + ".code")
            if not is_nonempty_string(finding.get("message")):
                bad("finding message must be a non-empty string", base + ".message")
            if "field" in finding and not isinstance(finding.get("field"), str):
                bad("finding field must be a string when present", base + ".field")

    digest = supply.get("attestationDigest")
    digest_valid = is_sha256_hex(digest)
    if not digest_valid:
        bad("attestationDigest must be 64 lowercase hex characters", "attestationDigest")

    if digest_valid:
        excluded = ("attestationDigest", "signature") if evidence_version == 2 else ("attestationDigest",)
        try:
            body = {key: value for key, value in supply.items() if key not in excluded}
            recomputed = fingerprint(body)
        except CanonicalJsonError:
            ok = False
            issues.add("supply-invalid", "supply is not canonicalizable JSON data", "supply")
        else:
            if recomputed != digest:
                ok = False
                if evidence_version == 2:
                    issues.add(
                        "supply-digest-mismatch",
                        "attestationDigest does not equal sha256Hex(canonicalJson(supply without attestationDigest and signature))",
                        "supply.attestationDigest",
                    )
                else:
                    issues.add(
                        "supply-digest-mismatch",
                        "attestationDigest does not equal sha256Hex(canonicalJson(supply without attestationDigest))",
                        "supply.attestationDigest",
                    )

    if require_verdict == "pass" and verdict_valid and verdict != "pass":
        ok = False
        issues.add("supply-verdict", 'supply verdict is "%s" but requireSupplyVerdict is "pass"' % (verdict,), "supply.verdict")
    return ok, (digest if digest_valid else None)


def verify_supply_signature(supply, supply_key, options, issues):
    """v2: Ed25519 signature over "agent-supply-v1:attestation:" + attestationDigest."""
    if not isinstance(supply, dict):
        return False
    signature = supply.get("signature")
    if signature is None:
        issues.add("supply-signature-missing", "supply.signature is required in evidenceVersion 2", "supply.signature")
        return False
    if not isinstance(signature, dict):
        issues.add("supply-signature-invalid", "supply.signature must be an object", "supply.signature")
        return False
    for key in signature:
        if key not in SUPPLY_SIGNATURE_KEYS:
            issues.add("supply-signature-invalid", 'unknown member "%s" in supply.signature' % (key,), "supply.signature." + key)
            return False
    for key in ("alg", "keyId", "value"):
        if key not in signature:
            issues.add("supply-signature-invalid", "supply.signature.%s is required" % key, "supply.signature." + key)
            return False
    if signature.get("alg") != "Ed25519":
        issues.add("supply-signature-invalid", 'supply.signature.alg must be "Ed25519"', "supply.signature.alg")
        return False
    key_id = signature.get("keyId")
    if not is_nonempty_string(key_id):
        issues.add("supply-signature-invalid", "supply.signature.keyId must be a non-empty string", "supply.signature.keyId")
        return False
    value = signature.get("value")
    sig_bytes = b64url_decode_strict(value) if isinstance(value, str) else None
    if sig_bytes is None or len(sig_bytes) != 64:
        issues.add(
            "supply-signature-invalid",
            "supply.signature.value must be unpadded base64url of exactly 64 bytes (Ed25519 signature)",
            "supply.signature.value",
        )
        return False
    digest = supply.get("attestationDigest")
    if not is_sha256_hex(digest):
        issues.add("supply-signature-invalid", "cannot verify supply signature: attestationDigest is not 64 hex", "supply.attestationDigest")
        return False
    if supply_key is None:
        issues.add("supply-key-missing", "supplyPublicKeyJwk is required in evidenceVersion 2 (pinned Ed25519 public key)", "supply-key")
        return False
    if supply_key.get("problem") is not None or supply_key.get("kind") != "ed25519":
        issues.add(
            "supply-key-invalid",
            "supply public key is not a usable Ed25519 OKP JWK" + (" (%s)" % supply_key["problem"] if supply_key.get("problem") else ""),
            "supply-key",
        )
        return False
    expected_key_id = options.get("expected_supply_key_id")
    if expected_key_id is not None and key_id != expected_key_id:
        issues.add("supply-key-id-mismatch", "supply.signature.keyId does not match expectedSupplyKeyId", "supply.signature.keyId")
        return False
    message = (SUPPLY_SIGNATURE_PREFIX + digest).encode("utf-8")
    if not ed25519_verify(supply_key["pub"], message, sig_bytes):
        issues.add("supply-signature-invalid", "Ed25519 supply signature did not verify over the attestation digest", "supply.signature.value")
        return False
    return True


# ======================================================================================
# Guard audit chain
# ======================================================================================
def guard_event_hash(event):
    """Recompute one guard audit event hash (omni-guard compatible). Raises CanonicalJsonError."""
    if not isinstance(event, dict):
        raise CanonicalJsonError("event is not an object")
    payload = {}
    for key in GUARD_EVENT_CORE_KEYS:
        if key not in event:
            raise CanonicalJsonError("missing core member %s" % key)
        payload[key] = event[key]
    for key in GUARD_EVENT_OPTIONAL_STRING_KEYS:
        value = event.get(key)
        payload[key] = "" if value is None else value
    if "evidenceId" in event:
        payload["evidenceId"] = event["evidenceId"]
    return fingerprint(payload)


def format_event_seq(seq):
    if isinstance(seq, float) and seq.is_integer():
        seq = int(seq)
    return str(seq)


def verify_guard_chain(events, evidence_version, issues):
    """Verify seq/prevHash/hash chain. Returns (ok, root or None). v2 adds strict members + id."""
    def fail(message, index=None):
        issues.add("guard-chain-invalid", "guard audit chain is invalid: " + message,
                   ("guard.audit[%d]" % index) if index is not None else "guard.audit")
        return False, None

    if not isinstance(events, list):
        issues.add("guard-invalid", "guard.audit must be an array of guard audit events", "guard.audit")
        return False, None
    expected_prev = GUARD_GENESIS_HASH
    expected_seq = 1
    last_hash = None
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            return fail("[invalid-event] guard audit event at index %d is not an object" % index, index)
        if evidence_version == 2:
            unknown = [key for key in event if key not in GUARD_EVENT_KEYS_V2_SET]
            if unknown:
                return fail('[invalid-event] unknown member "%s" in guard audit event' % (unknown[0],), index)
            seq_value = event.get("seq")
            if isinstance(seq_value, (int, float)) and not isinstance(seq_value, bool) and not (isinstance(seq_value, float) and not math.isfinite(seq_value)):
                if isinstance(seq_value, float) and not seq_value.is_integer():
                    expected_id = None
                else:
                    expected_id = "evt-" + format_event_seq(seq_value).zfill(6)
                if expected_id is not None and event.get("id") != expected_id:
                    return fail('[id-mismatch] guard audit event id must be "%s"' % expected_id, index)
        if not _num_eq(event.get("seq"), expected_seq):
            return fail("[sequence-gap] expected guard audit seq %d, found %s" % (expected_seq, _describe(event.get("seq"))), index)
        if event.get("prevHash") != expected_prev:
            return fail("[prev-mismatch] event seq %d prevHash does not equal the previous event hash (or the genesis hash)" % expected_seq, index)
        try:
            recomputed = guard_event_hash(event)
        except CanonicalJsonError:
            return fail("[hash-mismatch] event seq %d contains a member that is not canonical JSON data and cannot be hashed" % expected_seq, index)
        if recomputed != event.get("hash"):
            return fail("[hash-mismatch] event seq %d hash does not match the recomputed hash of its hashed fields" % expected_seq, index)
        expected_prev = recomputed
        last_hash = recomputed
        expected_seq += 1
    return True, last_hash


def _describe(value):
    if isinstance(value, str):
        return '"%s"' % value
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return type(value).__name__


def verify_guard_and_event(guard, version, pack_evidence_id, receipt, checks, issues, options=None):
    """Guard envelope, chain, root, executed-event link and (v2) anchor.
    Mutates checks.guardAudit/guardRoot/guardAnchor/guardEvent. Mirrors the TS flow."""
    if not isinstance(guard, dict):
        issues.add(
            "guard-invalid",
            "guard must be an object with audit, root and anchor" if version == 2 else "guard must be an object with audit and root",
            "guard",
        )
        return
    allowed = GUARD_KEYS_V2 if version == 2 else GUARD_KEYS_V1
    for key in guard:
        if key not in allowed:
            issues.add("guard-invalid", 'unknown member "%s"' % (key,), "guard." + key)
    audit = guard.get("audit")
    root_value = guard.get("root")
    if not isinstance(audit, list):
        issues.add("guard-invalid", "guard.audit must be an array of guard audit events", "guard.audit")
    if not is_sha256_hex(root_value):
        issues.add("guard-invalid", "guard.root must be 64 lowercase hex characters", "guard.root")
    if not isinstance(audit, list):
        return

    chain_ok, _last = verify_guard_chain(audit, version, issues)
    if chain_ok:
        checks["guardAudit"] = True

    computed_root = GUARD_GENESIS_HASH if len(audit) == 0 else (
        audit[-1].get("hash") if isinstance(audit[-1], dict) and isinstance(audit[-1].get("hash"), str) else None
    )
    if is_sha256_hex(root_value) and computed_root is not None and root_value == computed_root:
        checks["guardRoot"] = True
    else:
        issues.add(
            "guard-root-mismatch",
            "guard.root must equal the genesis hash (64 zeros) for an empty audit chain" if len(audit) == 0
            else "guard.root does not equal the hash of the last guard audit event",
            "guard.root",
        )

    if version == 2 and options is not None:
        verify_guard_anchor(guard, options.get("guard_key"), options, checks, issues)

    # Executed-event link.
    receipt_action = read_receipt_action(receipt)
    evidence_id = pack_evidence_id if is_sha256_hex(pack_evidence_id) else None
    if receipt_action is None or evidence_id is None:
        return
    body = receipt.get("body") if isinstance(receipt, dict) and isinstance(receipt.get("body"), dict) else None
    if body is None:
        return
    has_approval = "approval" in body
    approval = body.get("approval") if has_approval else None
    approval_id = None
    if isinstance(approval, dict) and isinstance(approval.get("payload"), dict):
        candidate = approval["payload"].get("approvalId")
        if is_nonempty_string(candidate):
            approval_id = candidate
    candidates = [
        event for event in audit
        if isinstance(event, dict)
        and event.get("type") == "executed"
        and event.get("result") == "success"
        and event.get("evidenceId") == evidence_id
        and event.get("action") == receipt_action["action"]
        and event.get("service") == receipt_action["service"]
        and event.get("fingerprint") == receipt_action["paramsFingerprint"]
    ]
    if not candidates:
        issues.add(
            "guard-event-missing",
            "no executed/success guard audit event matches pack.evidenceId and the receipt action.action, action.service and action.paramsFingerprint",
            "guard.audit",
        )
        return
    if has_approval:
        linked = any(approval_id is not None and event.get("approvalId") == approval_id for event in candidates)
    else:
        linked = any("approvalId" not in event for event in candidates)
    if linked:
        # v2: the matching event only counts when the whole strict chain is valid.
        checks["guardEvent"] = checks["guardAudit"] if version == 2 else True
        return
    if not has_approval:
        message = "executed/success guard audit event carries an approvalId but the receipt embeds no approval"
    elif approval_id is None:
        message = "receipt embeds an approval whose payload.approvalId is missing or malformed"
    else:
        message = 'executed/success guard audit event approvalId does not equal the receipt approval id "%s"' % approval_id
    issues.add("approval-link-mismatch", message, "guard.audit")


def read_receipt_action(receipt):
    if not isinstance(receipt, dict) or not isinstance(receipt.get("body"), dict):
        return None
    action = receipt["body"].get("action")
    if not isinstance(action, dict):
        return None
    if not is_nonempty_string(action.get("action")) or not is_nonempty_string(action.get("service")):
        return None
    if not is_sha256_hex(action.get("paramsFingerprint")):
        return None
    return {
        "action": action["action"], "service": action["service"],
        "paramsFingerprint": action["paramsFingerprint"],
    }


# ======================================================================================
# Guard audit anchor (v2)
# ======================================================================================
def _signer_object_problem(signer, allowed_keys, label):
    if not isinstance(signer, dict):
        return "%s must be an object" % label
    for key in signer:
        if key not in allowed_keys:
            return 'unknown member "%s" in %s' % (key, label)
    if not is_nonempty_string(signer.get("keyId")):
        return "%s.keyId must be a non-empty string" % label
    if "id" in signer and not isinstance(signer.get("id"), str):
        return "%s.id must be a string when present" % label
    if "name" in signer and not isinstance(signer.get("name"), str):
        return "%s.name must be a string when present" % label
    return None


def _envelope_signature_problem(signature, label, allowed_keys):
    """Check a strict {alg:'ES256', value:<64-byte unpadded base64url>} envelope."""
    if not isinstance(signature, dict):
        return "%s must be an object" % label
    for key in signature:
        if key not in allowed_keys:
            return 'unknown member "%s" in %s' % (key, label)
    if "alg" not in signature or "value" not in signature:
        return "%s must contain alg and value" % label
    if signature.get("alg") != "ES256":
        return '%s.alg must be "ES256"' % label
    value = signature.get("value")
    raw = b64url_decode_strict(value) if isinstance(value, str) else None
    if raw is None or len(raw) != 64:
        return "%s.value must be unpadded base64url encoding exactly 64 bytes (IEEE-P1363 r||s)" % label
    return None


def verify_guard_anchor(guard, guard_key, options, checks, issues):
    """Verify guard.anchor (v2) with the pinned guard key. Mirrors the TS guard-anchor
    verifier and the evidence-level error mapping. Mutates checks.guardAnchor."""
    anchor = guard.get("anchor") if isinstance(guard, dict) else None
    if anchor is None:
        issues.add("guard-anchor-missing", "guard.anchor is required for evidenceVersion 2 (a signed guard audit anchor)", "guard.anchor")
        return

    shape = []

    def bad(code, message, path=None):
        shape.append((code, message, path))

    if not isinstance(anchor, dict):
        bad("invalid-guard-anchor", "guard audit anchor must be an object")
    else:
        for key in anchor:
            if key not in GUARD_ANCHOR_KEYS:
                bad("guard-anchor-malformed", 'unknown member "%s"' % (key,), key)
        if not _num_eq(anchor.get("anchorVersion"), 1):
            bad("guard-anchor-unsupported-version", "unsupported guard anchor version (this verifier implements 1)", "anchorVersion")
        if not is_sha256_hex(anchor.get("auditRoot")):
            bad("guard-anchor-malformed", "must be 64 lowercase hex characters (guard audit root)", "auditRoot")
        if not is_nonnegative_integer(anchor.get("chainLength")):
            bad("guard-anchor-malformed", "must be a non-negative integer (number of guard audit events)", "chainLength")
        if not is_canonical_timestamp(anchor.get("issuedAt")):
            bad("guard-anchor-malformed", "must be a canonical UTC timestamp (Date#toISOString)", "issuedAt")
        signer = anchor.get("signer")
        if not isinstance(signer, dict):
            bad("guard-anchor-malformed", "must be an object", "signer")
        else:
            for key in signer:
                if key not in GUARD_ANCHOR_SIGNER_KEYS:
                    bad("guard-anchor-malformed", 'unknown member "%s"' % (key,), "signer." + key)
            if not is_nonempty_string(signer.get("keyId")):
                bad("guard-anchor-malformed", "must be a non-empty string", "signer.keyId")
            if "id" in signer and not isinstance(signer.get("id"), str):
                bad("guard-anchor-malformed", "must be a string", "signer.id")
            if "name" in signer and not isinstance(signer.get("name"), str):
                bad("guard-anchor-malformed", "must be a string", "signer.name")
        signature = anchor.get("signature")
        if isinstance(signature, dict):
            for key in signature:
                if key not in ENVELOPE_SIGNATURE_KEYS:
                    bad("guard-anchor-invalid-signature", 'unknown member "%s"' % (key,), "signature." + key)
        problem = _signature_envelope_problem(signature)
        if problem:
            bad("guard-anchor-invalid-signature", problem, "signature")
    if shape:
        for code, message, path in shape:
            mapped = "guard-anchor-invalid"
            path_text = ("guard.anchor." + path) if path is not None else "guard.anchor"
            issues.add(mapped, "[%s] %s" % (code, message), path_text)
        return

    signer = anchor["signer"]
    try:
        digest = fingerprint({key: value for key, value in anchor.items() if key != "signature"})
    except CanonicalJsonError:
        issues.add("guard-anchor-invalid", "[guard-anchor-malformed] guard audit anchor is not canonicalizable JSON data", "guard.anchor")
        return

    expected_guard_key_id = options.get("expected_guard_key_id")
    if expected_guard_key_id is not None and signer["keyId"] != expected_guard_key_id:
        issues.add(
            "guard-anchor-signer-key-id-mismatch",
            "[guard-anchor-key-id-mismatch] guard anchor signer.keyId does not match expectedSignerKeyId",
            "guard.anchor.signer.keyId",
        )
        # TS keeps verifying; the key-id mismatch alone makes the result not ok. Continue.
    if guard_key is None:
        issues.add("guard-key-missing", "guardPublicKeyJwk is required for evidenceVersion 2 (pinned P-256 public key that signed guard.anchor)", "guard.anchor")
        return
    if guard_key.get("problem") is not None or guard_key.get("kind") != "p256":
        issues.add("guard-key-invalid", "guardPublicKeyJwk is not a usable P-256 public JWK", "guard.anchor")
        return
    sig_bytes = b64url_decode_strict(anchor["signature"]["value"])
    message = (GUARD_ANCHOR_SIGNATURE_PREFIX + digest).encode("utf-8")
    if sig_bytes is None or not p256_verify(guard_key["x"], guard_key["y"], message, sig_bytes):
        issues.add(
            "guard-anchor-signature-invalid",
            "[guard-anchor-signature-invalid] guard anchor signature did not verify with the pinned guard/host key",
            "guard.anchor.signature.value",
        )
        return

    anchor_ok = expected_guard_key_id is None or signer["keyId"] == expected_guard_key_id
    guard_root = guard.get("root") if isinstance(guard, dict) else None
    if is_sha256_hex(guard_root) and guard_root != anchor["auditRoot"]:
        issues.add(
            "guard-anchor-root-mismatch",
            "[guard-anchor-root-mismatch] guard anchor auditRoot does not match expectedRoot",
            "guard.anchor.auditRoot",
        )
        anchor_ok = False
    audit = guard.get("audit") if isinstance(guard, dict) else None
    if isinstance(audit, list) and anchor["chainLength"] != len(audit):
        issues.add(
            "guard-anchor-chain-length-mismatch",
            "[guard-anchor-chain-length-mismatch] guard anchor chainLength does not match expectedChainLength",
            "guard.anchor.chainLength",
        )
        anchor_ok = False
    issued_ms = canonical_timestamp_to_ms(anchor["issuedAt"])
    now_ms = options.get("now_ms")
    if issued_ms is not None and now_ms is not None and issued_ms > now_ms:
        issues.add(
            "guard-anchor-issued-in-future",
            "[guard-anchor-issued-in-future] guard anchor issuedAt is in the future relative to the evaluation time",
            "guard.anchor.issuedAt",
        )
        anchor_ok = False
    if anchor_ok:
        checks["guardAnchor"] = True




# ======================================================================================
# Receipt and approval attestation (receipt format v1, approval format v1)
# ======================================================================================
def _signature_envelope_problem(signature):
    """Problem with a `{alg, value}` signature envelope (extra members allowed), or None."""
    if not isinstance(signature, dict):
        return "signature must be an object"
    if signature.get("alg") != "ES256":
        return 'signature.alg must be "ES256"'
    value = signature.get("value")
    if not isinstance(value, str):
        return "signature.value must be an unpadded base64url string"
    raw = b64url_decode_strict(value)
    if raw is None or len(raw) != 64:
        return "signature.value must encode exactly 64 bytes (IEEE-P1363 r||s)"
    return None


def collect_body_issues(body):
    """Structure issues for a receipt body. Returns [(path, message)] relative to the body."""
    out = []

    def bad(path, message):
        out.append((path, message))

    if not is_nonempty_string(body.get("id")):
        bad("id", "must be a non-empty string")
    if not is_canonical_timestamp(body.get("issuedAt")):
        bad("issuedAt", "must be a canonical UTC timestamp (Date#toISOString)")
    issuer = body.get("issuer")
    if not isinstance(issuer, dict):
        bad("issuer", "must be an object")
    else:
        if not is_nonempty_string(issuer.get("keyId")):
            bad("issuer.keyId", "must be a non-empty string")
        if "id" in issuer and not isinstance(issuer.get("id"), str):
            bad("issuer.id", "must be a string")
        if "name" in issuer and not isinstance(issuer.get("name"), str):
            bad("issuer.name", "must be a string")
    actor = body.get("actor")
    if not isinstance(actor, dict):
        bad("actor", "must be an object")
    else:
        if actor.get("type") not in ACTOR_TYPES:
            bad("actor.type", "must be one of %s" % ", ".join(ACTOR_TYPES))
        if not is_nonempty_string(actor.get("id")):
            bad("actor.id", "must be a non-empty string")
        if "name" in actor and not isinstance(actor.get("name"), str):
            bad("actor.name", "must be a string")
    action = body.get("action")
    if not isinstance(action, dict):
        bad("action", "must be an object")
    else:
        if not is_nonempty_string(action.get("service")):
            bad("action.service", "must be a non-empty string")
        if not is_nonempty_string(action.get("action")):
            bad("action.action", "must be a non-empty string")
        if not is_nonempty_string(action.get("resource")):
            bad("action.resource", "must be a non-empty string")
        if not is_sha256_hex(action.get("paramsFingerprint")):
            bad("action.paramsFingerprint", "must be 64 lowercase hex characters (SHA-256 of canonical params)")
    decision = body.get("decision")
    if not isinstance(decision, dict):
        bad("decision", "must be an object")
    else:
        if decision.get("decision") not in DECISIONS:
            bad("decision.decision", "must be one of %s" % ", ".join(DECISIONS))
        if decision.get("risk") not in RISK_LEVELS:
            bad("decision.risk", "must be one of %s" % ", ".join(RISK_LEVELS))
        if decision.get("reversibility") not in REVERSIBILITIES:
            bad("decision.reversibility", "must be one of %s" % ", ".join(REVERSIBILITIES))
        if "policyId" in decision and not isinstance(decision.get("policyId"), str):
            bad("decision.policyId", "must be a string")
    outcome = body.get("outcome")
    if not isinstance(outcome, dict):
        bad("outcome", "must be an object")
    else:
        if outcome.get("status") not in OUTCOME_STATUSES:
            bad("outcome.status", "must be one of %s" % ", ".join(OUTCOME_STATUSES))
        if not is_canonical_timestamp(outcome.get("startedAt")):
            bad("outcome.startedAt", "must be a canonical UTC timestamp (Date#toISOString)")
        if not is_canonical_timestamp(outcome.get("finishedAt")):
            bad("outcome.finishedAt", "must be a canonical UTC timestamp (Date#toISOString)")
        if "errorCode" in outcome and not isinstance(outcome.get("errorCode"), str):
            bad("outcome.errorCode", "must be a string")
        if "resultSummary" in outcome and not isinstance(outcome.get("resultSummary"), str):
            bad("outcome.resultSummary", "must be a string")
    if "chain" in body:
        chain = body.get("chain")
        if not isinstance(chain, dict):
            bad("chain", "must be an object")
        else:
            if not is_nonempty_string(chain.get("chainId")):
                bad("chain.chainId", "must be a non-empty string")
            seq = chain.get("seq")
            if not (isinstance(seq, (int, float)) and not isinstance(seq, bool) and math.isfinite(seq) and float(seq).is_integer() and seq >= 1):
                bad("chain.seq", "must be an integer >= 1")
            elif seq == 1:
                if not ("prevReceipt" in chain and chain.get("prevReceipt") is None):
                    bad("chain.prevReceipt", "must be null for seq 1")
            elif not is_sha256_hex(chain.get("prevReceipt")):
                bad("chain.prevReceipt", "must be the 64-hex digest of the previous receipt for seq > 1")
    if "auditAnchor" in body and not is_sha256_hex(body.get("auditAnchor")):
        bad("auditAnchor", "must be 64 lowercase hex characters (SHA-256)")
    if "display" in body:
        display = body.get("display")
        if not isinstance(display, dict):
            bad("display", "must be an object")
        elif "summary" in display and not isinstance(display.get("summary"), str):
            bad("display.summary", "must be a string")
    return out


def validate_approval_attestation(attestation):
    """Structure issues for an approval attestation. Returns [(path or None, message)]."""
    out = []

    def bad(path, message):
        out.append((path, message))

    if not isinstance(attestation, dict):
        bad(None, "approval must be an object")
        return out
    payload = attestation.get("payload")
    if not isinstance(payload, dict):
        bad("payload", "approval.payload must be an object")
    else:
        if not _num_eq(payload.get("version"), 1):
            bad("payload.version", "unsupported approval version (this verifier implements 1)")
        if not is_nonempty_string(payload.get("approvalId")):
            bad("payload.approvalId", "must be a non-empty string")
        approver = payload.get("approver")
        if not isinstance(approver, dict):
            bad("payload.approver", "must be an object")
        else:
            if not is_nonempty_string(approver.get("id")):
                bad("payload.approver.id", "must be a non-empty string")
            if not is_nonempty_string(approver.get("keyId")):
                bad("payload.approver.keyId", "must be a non-empty string")
            if "name" in approver and not isinstance(approver.get("name"), str):
                bad("payload.approver.name", "must be a string")
        for field in ("actor", "service", "action", "resource"):
            if not is_nonempty_string(payload.get(field)):
                bad("payload." + field, "must be a non-empty string")
        if not is_sha256_hex(payload.get("paramsFingerprint")):
            bad("payload.paramsFingerprint", "must be 64 lowercase hex characters (SHA-256 of canonical params)")
        if not is_canonical_timestamp(payload.get("approvedAt")):
            bad("payload.approvedAt", "must be a canonical UTC timestamp (Date#toISOString)")
        if not is_canonical_timestamp(payload.get("expiresAt")):
            bad("payload.expiresAt", "must be a canonical UTC timestamp (Date#toISOString)")
        if "note" in payload and not isinstance(payload.get("note"), str):
            bad("payload.note", "must be a string")
    problem = _signature_envelope_problem(attestation.get("signature"))
    if problem:
        bad("signature", problem)
    return out


def verify_approval_attestation(approval, options):
    """Verify an approval on its own. Returns (ok, issues) where issues are {code, path, message}
    with paths relative to the approval attestation."""
    out = []
    payload = approval.get("payload")
    shape = validate_approval_attestation(approval)
    if shape:
        for path, message in shape:
            item = {"code": "approval-malformed", "message": message}
            if path is not None:
                item["path"] = path
            out.append(item)
        return False, out
    expected_key_id = options.get("expected_approver_key_id")
    if expected_key_id is not None and payload["approver"]["keyId"] != expected_key_id:
        out.append({"code": "approver-key-id-mismatch", "path": "payload.approver.keyId",
                    "message": "approval approver.keyId does not match expectedApproverKeyId"})
    approver_key = options.get("approver_key")
    if approver_key is None:
        out.append({"code": "approver-key-missing", "path": "approverPublicKeyJwk",
                    "message": "an approver public key is required to verify an approval"})
        return False, out
    if approver_key.get("problem") is not None or approver_key.get("kind") != "p256":
        out.append({"code": "approver-key-invalid", "path": "approverPublicKeyJwk",
                    "message": "approver public key is not a valid P-256 JWK"})
        return False, out
    try:
        digest = fingerprint(payload)
    except CanonicalJsonError:
        out.append({"code": "approval-malformed", "path": "payload", "message": "approval payload is not canonicalizable JSON data"})
        return False, out
    sig_bytes = b64url_decode_strict(approval["signature"]["value"])
    message = (APPROVAL_SIGNATURE_PREFIX + digest).encode("utf-8")
    if sig_bytes is None or not p256_verify(approver_key["x"], approver_key["y"], message, sig_bytes):
        out.append({"code": "approval-signature-invalid", "path": "signature.value",
                    "message": "approval signature did not verify with the approver key"})
        return False, out
    approved_ms = canonical_timestamp_to_ms(payload["approvedAt"])
    expires_ms = canonical_timestamp_to_ms(payload["expiresAt"])
    if not (expires_ms > approved_ms):
        out.append({"code": "approval-window-invalid", "path": "payload.expiresAt",
                    "message": "expiresAt must be after approvedAt"})
    now_ms = options.get("now_ms")
    if now_ms is not None and not (now_ms < expires_ms):
        out.append({"code": "approval-expired", "path": "payload.expiresAt",
                    "message": "approval has expired at the evaluation time (now must be before expiresAt)"})
    return (len(out) == 0), out


def verify_receipt(receipt, options, issues):
    """Verify a receipt (format v1). Returns (ok, receiptBodyDigest or None).
    Evidence-level errors are recorded as code `receipt-invalid` with message `[<code>] <message>`."""
    wrapped = []

    def add_rc(code, message, path=None):
        if path is None:
            full_path = "receipt"
        elif path in ("issuerPublicKeyJwk", "approverPublicKeyJwk", "expectedParams", "now"):
            full_path = path
        else:
            full_path = "receipt." + path
        wrapped.append((code, message, full_path))
        issues.add("receipt-invalid", "[%s] %s" % (code, message), full_path)

    def finish(ok, digest=None):
        return ok, digest

    if not isinstance(receipt, dict):
        add_rc("invalid-receipt", "receipt must be an object")
        return finish(False)
    raw_body = receipt.get("body")
    if not isinstance(raw_body, dict):
        add_rc("invalid-receipt", "receipt.body must be an object", "body")
        return finish(False)
    if not _num_eq(raw_body.get("version"), 1):
        add_rc("unsupported-version", "unsupported receipt version; this verifier implements version 1", "body.version")
        return finish(False)
    sig_problem = _signature_envelope_problem(receipt.get("signature"))
    if sig_problem:
        add_rc("invalid-signature", sig_problem, "signature")
    for path, message in collect_body_issues(raw_body):
        add_rc("invalid-body", message, path)
    if wrapped:
        return finish(False)

    try:
        digest = fingerprint(raw_body)
    except CanonicalJsonError:
        add_rc("invalid-body", "receipt body is not canonicalizable JSON data", "body")
        return finish(False)

    issuer_key = options.get("issuer_key")
    if issuer_key is None or issuer_key.get("problem") is not None or issuer_key.get("kind") != "p256":
        add_rc("issuer-key-invalid", "issuer public key is not a valid P-256 JWK", "issuerPublicKeyJwk")
        return finish(False)
    sig_bytes = b64url_decode_strict(receipt["signature"]["value"])
    message = (RECEIPT_SIGNATURE_PREFIX + digest).encode("utf-8")
    if sig_bytes is None or not p256_verify(issuer_key["x"], issuer_key["y"], message, sig_bytes):
        add_rc("signature-invalid", "issuer signature did not verify over the canonical receipt body", "signature.value")
        return finish(False)

    expected_issuer_key_id = options.get("expected_issuer_key_id")
    if expected_issuer_key_id is not None and raw_body["issuer"].get("keyId") != expected_issuer_key_id:
        add_rc("issuer-key-id-mismatch", "receipt issuer.keyId does not match expectedIssuerKeyId", "issuer.keyId")

    started_ms = canonical_timestamp_to_ms(raw_body["outcome"]["startedAt"])
    finished_ms = canonical_timestamp_to_ms(raw_body["outcome"]["finishedAt"])
    if not (finished_ms is not None and started_ms is not None and finished_ms >= started_ms):
        add_rc("outcome-time-order", "outcome.finishedAt must not be before outcome.startedAt", "outcome.finishedAt")

    if "expected_params" in options:
        try:
            actual = params_fingerprint(options["expected_params"])
        except CanonicalJsonError:
            actual = None
        if actual is None:
            add_rc("invalid-options", "expectedParams must be JSON data", "expectedParams")
        elif actual != raw_body["action"]["paramsFingerprint"]:
            add_rc("params-mismatch", "action.paramsFingerprint does not equal the canonical SHA-256 of expectedParams", "action.paramsFingerprint")

    if "approval" not in raw_body:
        if options.get("require_approval") is True:
            add_rc("approval-missing", "requireApproval is set but the receipt embeds no approval attestation", "approval")
    else:
        approval = raw_body["approval"]
        approval_ok, approval_issues = verify_approval_attestation(approval, options)
        for item in approval_issues:
            rel = ("approval." + item["path"]) if item.get("path") is not None else "approval"
            add_rc(item["code"], item["message"], rel)
        if isinstance(approval, dict) and isinstance(approval.get("payload"), dict) and not validate_approval_attestation(approval):
            payload = approval["payload"]
            target = {
                "actor": raw_body["actor"]["id"],
                "service": raw_body["action"]["service"],
                "action": raw_body["action"]["action"],
                "resource": raw_body["action"]["resource"],
                "paramsFingerprint": raw_body["action"]["paramsFingerprint"],
            }
            checks_binding = [
                ("approval-actor-mismatch", "payload.actor", payload["actor"] == target["actor"],
                 "approval actor does not match the receipt actor id"),
                ("approval-service-mismatch", "payload.service", payload["service"] == target["service"],
                 "approval service does not match the receipt action.service"),
                ("approval-action-mismatch", "payload.action", payload["action"] == target["action"],
                 "approval action does not match the receipt action.action"),
                ("approval-resource-mismatch", "payload.resource", payload["resource"] == target["resource"],
                 "approval resource does not match the receipt action.resource"),
                ("approval-params-mismatch", "payload.paramsFingerprint", payload["paramsFingerprint"] == target["paramsFingerprint"],
                 "approval paramsFingerprint does not match the receipt action.paramsFingerprint (parameters changed after approval?)"),
            ]
            for code, rel_path, good, text in checks_binding:
                if not good:
                    add_rc(code, text, "approval." + rel_path)
                    approval_ok = False
            approved_ms = canonical_timestamp_to_ms(payload["approvedAt"])
            expires_ms = canonical_timestamp_to_ms(payload["expiresAt"])
            if approved_ms > started_ms:
                add_rc("approval-after-execution", "approval approvedAt is after outcome.startedAt", "approval.payload.approvedAt")
                approval_ok = False
            if started_ms >= expires_ms:
                add_rc("approval-expired-at-execution", "approval had already expired when execution started (outcome.startedAt)", "approval.payload.expiresAt")
                approval_ok = False
        else:
            approval_ok = False
        _ = approval_ok
    return finish(len(wrapped) == 0, digest)


def receipt_digest_of(receipt_or_body):
    """Mirror receiptDigest(): body digest when the value looks like a whole receipt."""
    if (isinstance(receipt_or_body, dict) and isinstance(receipt_or_body.get("body"), dict)
            and isinstance(receipt_or_body.get("signature"), dict)):
        return fingerprint(receipt_or_body["body"])
    return fingerprint(receipt_or_body)


# ======================================================================================
# Evidence witness statements / quorum (v2)
# ======================================================================================
def _witness_statement_shape(statement):
    """Shape issues for an evidence witness statement: [(code, path or None, message)]."""
    out = []

    def bad(code, path, message):
        out.append((code, path, message))

    if not isinstance(statement, dict):
        bad("invalid-evidence-witness", None, "evidence witness statement must be an object")
        return out
    for key in statement:
        if key not in WITNESS_KEYS:
            bad("evidence-witness-malformed", key, 'unknown member "%s"' % (key,))
    if not _num_eq(statement.get("evidenceWitnessVersion"), 1):
        bad("evidence-witness-unsupported-version", "evidenceWitnessVersion", "unsupported evidence witness version (this verifier implements 1)")
    if statement.get("kind") != "evidence-pack":
        bad("evidence-witness-malformed", "kind", 'must be "evidence-pack"')
    for field in ("evidenceId", "supplyDigest", "guardRoot", "receiptDigest"):
        if not is_sha256_hex(statement.get(field)):
            bad("evidence-witness-malformed", field, "must be 64 lowercase hex characters")
    if not is_canonical_timestamp(statement.get("issuedAt")):
        bad("evidence-witness-malformed", "issuedAt", "must be a canonical UTC timestamp (Date#toISOString)")
    witness = statement.get("witness")
    if not isinstance(witness, dict):
        bad("evidence-witness-malformed", "witness", "must be an object")
    else:
        for key in witness:
            if key not in WITNESS_SIGNER_KEYS:
                bad("evidence-witness-malformed", "witness." + key, 'unknown member "%s"' % (key,))
        if not is_nonempty_string(witness.get("keyId")):
            bad("evidence-witness-malformed", "witness.keyId", "must be a non-empty string")
        if "id" in witness and not isinstance(witness.get("id"), str):
            bad("evidence-witness-malformed", "witness.id", "must be a string")
        if "name" in witness and not isinstance(witness.get("name"), str):
            bad("evidence-witness-malformed", "witness.name", "must be a string")
    signature = statement.get("signature")
    if isinstance(signature, dict):
        for key in signature:
            if key not in ENVELOPE_SIGNATURE_KEYS:
                bad("evidence-witness-invalid-signature", "signature." + key, 'unknown member "%s"' % (key,))
    problem = _signature_envelope_problem(signature)
    if problem:
        bad("evidence-witness-invalid-signature", "signature", problem)
    return out


def verify_witness_quorum(witnesses, expected, witness_keys, threshold, now_ms, issues):
    """Verify every witness statement and the quorum (mirrors verifyEvidenceWitnessQuorum).
    Returns (ok, info {threshold, distinct, keyIds}). Every failure is reported at evidence
    level as `evidence-witness-quorum-failed` with message `[<witness-code>] <message>`."""
    threshold_value = threshold if (isinstance(threshold, int) and not isinstance(threshold, bool) and threshold >= 1) else 0
    info = {"threshold": threshold_value, "distinct": 0, "keyIds": []}
    errors_start = len(issues.errors)

    def report(code, message, index=None, path=None):
        base = ("witnesses[%d]" % index) if index is not None else "witnesses"
        full_path = (base + "." + path) if path else base
        issues.add("evidence-witness-quorum-failed", "[%s] %s" % (code, message), full_path)

    if not isinstance(witnesses, list) or len(witnesses) == 0:
        report("evidence-witness-malformed", "witnesses must be a non-empty array of evidence witness statements (a witness quorum is required for evidenceVersion 2)")
        return False, info
    if witness_keys is None:
        report("evidence-witness-malformed", "witness quorum cannot be evaluated: no pinned witness keys were supplied")
        return False, info
    if any(expected.get(field) is None for field in ("evidenceId", "supplyDigest", "guardRoot", "receiptDigest")):
        report("evidence-witness-malformed", "witness quorum cannot be evaluated: pack evidenceId, supply.attestationDigest, guard.root or receiptDigest is missing or malformed")
        return False, info

    verified = []
    matching = []
    for index, statement in enumerate(witnesses):
        shape = _witness_statement_shape(statement)
        if shape:
            for code, path, message in shape:
                report(code, message, index, path)
            continue
        key_id = statement["witness"]["keyId"]
        if key_id not in witness_keys:
            report("evidence-witness-key-missing", 'no pinned witness key for keyId "%s"; the statement cannot be counted' % (key_id,), index, "witness.keyId")
            continue
        key_record = witness_keys[key_id]
        if key_record.get("problem") is not None or key_record.get("kind") != "p256":
            report("evidence-witness-key-invalid", "pinned witness key is not a usable P-256 public JWK", index, "witnessKeys." + key_id)
            continue
        try:
            digest = fingerprint({key: value for key, value in statement.items() if key != "signature"})
        except CanonicalJsonError:
            report("evidence-witness-malformed", "witness statement is not canonicalizable JSON data", index)
            continue
        sig_bytes = b64url_decode_strict(statement["signature"]["value"])
        message = (EVIDENCE_WITNESS_SIGNATURE_PREFIX + digest).encode("utf-8")
        if sig_bytes is None or not p256_verify(key_record["x"], key_record["y"], message, sig_bytes):
            report("evidence-witness-signature-invalid", "evidence witness signature did not verify with the pinned witness key", index, "signature.value")
            continue
        issued_ms = canonical_timestamp_to_ms(statement["issuedAt"])
        if now_ms is not None and issued_ms is not None and issued_ms > now_ms:
            report("evidence-witness-issued-in-future", "evidence witness issuedAt is in the future relative to the evaluation time", index, "issuedAt")
            continue
        signer = statement["witness"]
        witness_id = signer.get("id") if "id" in signer and isinstance(signer.get("id"), str) and len(signer["id"]) > 0 else None
        item = {
            "index": index, "keyId": key_id, "witnessId": witness_id,
            "material": key_record["material"],
            "evidenceId": statement["evidenceId"], "supplyDigest": statement["supplyDigest"],
            "guardRoot": statement["guardRoot"], "receiptDigest": statement["receiptDigest"],
        }
        verified.append(item)
        head_match = True
        field_codes = (
            ("evidenceId", "evidence-witness-evidence-id-mismatch"),
            ("supplyDigest", "evidence-witness-supply-digest-mismatch"),
            ("guardRoot", "evidence-witness-guard-root-mismatch"),
            ("receiptDigest", "evidence-witness-receipt-digest-mismatch"),
        )
        for field, code in field_codes:
            if statement[field] != expected[field]:
                head_match = False
                report(code, "statement %s does not match the expected value" % field, index, field)
        if head_match:
            matching.append(item)

    if not verified:
        report("evidence-witness-quorum-threshold-not-met", "no verified evidence witness statements; threshold is %d" % threshold)
        return False, info

    # Distinctness: dedupe by witness keyId, witness.id AND pinned key material; a duplicate
    # is rejected (quorum fails closed) and not counted.
    seen_key_ids = set()
    seen_witness_ids = set()
    seen_materials = set()
    counted = []
    for item in matching:
        duplicate = False
        if item["keyId"] in seen_key_ids:
            duplicate = True
            report("evidence-witness-quorum-duplicate-signer", 'duplicate signer: witness keyId "%s" appears more than once in the quorum' % item["keyId"], item["index"])
        if item["witnessId"] is not None and item["witnessId"] in seen_witness_ids:
            duplicate = True
            report("evidence-witness-quorum-duplicate-signer", 'duplicate signer: witness id "%s" appears on statements from more than one keyId' % item["witnessId"], item["index"])
        if item["material"] in seen_materials:
            duplicate = True
            report(
                "evidence-witness-quorum-duplicate-signer",
                "duplicate signer: the same pinned witness key material (fingerprint %s) is counted under more than one keyId" % item["material"],
                item["index"],
            )
        if duplicate:
            continue
        seen_key_ids.add(item["keyId"])
        if item["witnessId"] is not None:
            seen_witness_ids.add(item["witnessId"])
        seen_materials.add(item["material"])
        counted.append(item)

    if len(counted) < threshold:
        report("evidence-witness-quorum-threshold-not-met", "need %d distinct verified witnesses for the expected evidence head, got %d" % (threshold, len(counted)))
    info = {"threshold": threshold, "distinct": len(counted), "keyIds": [item["keyId"] for item in counted]}
    return len(issues.errors) == errors_start, info




# ======================================================================================
# DER helpers (RFC 3161 TimeStampToken)
# ======================================================================================
class TimestampProblem(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def der_read(data, offset, end):
    """Read one DER TLV with strict minimal-length rules. Raises DerError."""
    if not (0 <= offset < end <= len(data)):
        raise DerError("unexpected end of input")
    tag = data[offset]
    if tag == 0x00 or (tag & 0x1F) == 0x1F:
        raise DerError("unsupported tag (zero or high-tag-number form)")
    if offset + 1 >= end:
        raise DerError("truncated length")
    first = data[offset + 1]
    pos = offset + 2
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise DerError("indefinite length is not valid DER")
    else:
        n = first & 0x7F
        if n > 4:
            raise DerError("length field is too long")
        if pos + n > end:
            raise DerError("truncated length")
        if data[pos] == 0x00:
            raise DerError("non-minimal length encoding")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
        if length < 0x80:
            raise DerError("non-minimal length encoding")
    if pos + length > end:
        raise DerError("content extends past the end of its container")
    return {"tag": tag, "start": offset, "cs": pos, "ce": pos + length, "end": pos + length}


def der_children(data, node):
    out = []
    pos = node["cs"]
    limit = node["ce"]
    while pos < limit:
        child = der_read(data, pos, limit)
        out.append(child)
        pos = child["end"]
        if len(out) > 100000:  # pragma: no cover - token size cap already bounds this
            raise DerError("too many DER elements")
    return out


def der_content(data, node):
    return data[node["cs"]:node["ce"]]


def der_expect(node, tag, name):
    if node["tag"] != tag:
        raise DerError("%s must have tag 0x%02x" % (name, tag))


def der_oid_value(data, node):
    if node["tag"] != 0x06:
        raise DerError("expected OBJECT IDENTIFIER")
    content = der_content(data, node)
    if len(content) == 0:
        raise DerError("empty OBJECT IDENTIFIER")
    if content[-1] & 0x80:
        raise DerError("truncated OBJECT IDENTIFIER")
    first = content[0]
    if first < 40:
        parts = [0, first]
    elif first < 80:
        parts = [1, first - 40]
    else:
        parts = [2, first - 80]
    value = 0
    in_run = False
    for byte in content[1:]:
        if not in_run and byte == 0x80:
            raise DerError("non-minimal OBJECT IDENTIFIER subidentifier")
        value = (value << 7) | (byte & 0x7F)
        if byte & 0x80:
            in_run = True
        else:
            parts.append(value)
            value = 0
            in_run = False
    if in_run:
        raise DerError("truncated OBJECT IDENTIFIER")
    if len(parts) > 128:  # pragma: no cover
        raise DerError("OBJECT IDENTIFIER too long")
    return ".".join(str(part) for part in parts)


def der_integer_small(data, node, name="INTEGER"):
    if node["tag"] != 0x02:
        raise DerError("%s must be an INTEGER" % name)
    content = der_content(data, node)
    if len(content) == 0 or len(content) > 8:
        raise DerError("%s has an unsupported length" % name)
    if content[0] & 0x80:
        raise DerError("%s is negative" % name)
    if len(content) > 1 and content[0] == 0x00 and not (content[1] & 0x80):
        raise DerError("%s is not minimally encoded" % name)
    return int.from_bytes(content, "big")


def der_integer_unsigned_bytes(data, node, name="INTEGER"):
    if node["tag"] != 0x02:
        raise DerError("%s must be an INTEGER" % name)
    content = der_content(data, node)
    if len(content) == 0:
        raise DerError("%s is empty" % name)
    if content[0] & 0x80:
        raise DerError("%s is negative" % name)
    if len(content) > 1 and content[0] == 0x00 and not (content[1] & 0x80):
        raise DerError("%s is not minimally encoded" % name)
    return content


def der_octet_bytes(data, node, name="OCTET STRING"):
    if node["tag"] != 0x04:
        raise DerError("%s must be an OCTET STRING" % name)
    return der_content(data, node)


def der_generalized_time_value(data, node):
    if node["tag"] != 0x18:
        raise DerError("GeneralizedTime must have tag 0x18")
    raw_bytes = der_content(data, node)
    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise DerError("GeneralizedTime is not UTF-8")
    match = re.match(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$", raw)
    if not match:
        raise DerError("GeneralizedTime: expected YYYYMMDDHHMMSS[.fraction]Z in UTC")
    fraction = match.group(7)
    if fraction is not None and (fraction.endswith("0") or len(fraction) > 9):
        raise DerError("GeneralizedTime: fractional seconds must be minimal and at most 9 digits")
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    if month < 1 or month > 12 or day < 1 or day > 31 or hour > 23 or minute > 59 or second > 59:
        raise DerError("GeneralizedTime: field out of range")
    try:
        dt = datetime.datetime(year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc)
    except ValueError:
        raise DerError("GeneralizedTime: invalid calendar date")
    ms = (int((fraction + "000")[:3]) if fraction is not None else 0)
    delta = dt - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
    total_ms = (delta.days * 86400 + delta.seconds) * 1000 + ms
    return {"raw": raw, "ms": total_ms, "iso": _ms_to_canonical(total_ms)}


def parse_timestamp_token(token_der):
    """Parse a DER TimeStampToken (CMS ContentInfo/SignedData/TSTInfo). Raises TimestampProblem."""
    if not isinstance(token_der, (bytes, bytearray)) or len(token_der) == 0:
        raise TimestampProblem("timestamp-token-malformed", "timestamp token must be a non-empty array of DER bytes")
    if len(token_der) > MAX_TIMESTAMP_TOKEN_BYTES:
        raise TimestampProblem("timestamp-token-malformed", "timestamp token is too large")
    try:
        return _parse_timestamp_token_inner(bytes(token_der))
    except TimestampProblem:
        raise
    except DerError as exc:
        raise TimestampProblem("timestamp-token-malformed", "malformed DER: %s" % (exc,))
    except (IndexError, ValueError, OverflowError) as exc:
        raise TimestampProblem("timestamp-token-malformed", "malformed timestamp token: %s" % (exc,))


def _parse_timestamp_token_inner(data):
    def p(code, message):
        raise TimestampProblem(code, message)

    # --- ContentInfo ---
    top = der_read(data, 0, len(data))
    if top["tag"] != 0x30:
        p("timestamp-token-malformed", "ContentInfo must be a SEQUENCE")
    if top["end"] != len(data):
        p("timestamp-token-malformed", "trailing bytes after ContentInfo")
    content_info = der_children(data, top)
    if len(content_info) != 2:
        p("timestamp-token-malformed", "ContentInfo must have exactly contentType and content")
    content_type = der_oid_value(data, content_info[0])
    if content_type != OID_SIGNED_DATA:
        p("timestamp-content-type-invalid", "ContentInfo.contentType must be id-signedData (%s), got %s" % (OID_SIGNED_DATA, content_type))
    wrapper = content_info[1]
    if wrapper["tag"] != 0xA0:
        p("timestamp-token-malformed", "ContentInfo.content must be [0] EXPLICIT")
    wrapper_children = der_children(data, wrapper)
    if len(wrapper_children) != 1:
        p("timestamp-token-malformed", "ContentInfo.content must wrap exactly one SignedData")
    signed_data_node = wrapper_children[0]
    if signed_data_node["tag"] != 0x30:
        p("timestamp-token-malformed", "SignedData must be a SEQUENCE")
    sd = der_children(data, signed_data_node)
    if len(sd) < 4:
        p("timestamp-token-malformed", "SignedData is missing required fields")
    sd_version = der_integer_small(data, sd[0], "SignedData.version")
    if sd_version != 3:
        p("timestamp-token-malformed", "SignedData.version must be 3 for a timestamp token (eContentType is not id-data)")
    digest_algorithms_node = sd[1]
    if digest_algorithms_node["tag"] != 0x31:
        p("timestamp-token-malformed", "SignedData.digestAlgorithms must be a SET")
    digest_algorithms = der_children(data, digest_algorithms_node)
    if len(digest_algorithms) == 0:
        p("timestamp-token-malformed", "SignedData.digestAlgorithms must not be empty")
    digest_oids = []
    for alg in digest_algorithms:
        if alg["tag"] != 0x30:
            p("timestamp-token-malformed", "digestAlgorithms entries must be AlgorithmIdentifiers")
        parts = der_children(data, alg)
        if len(parts) < 1 or len(parts) > 2:
            p("timestamp-token-malformed", "malformed AlgorithmIdentifier in digestAlgorithms")
        oid = der_oid_value(data, parts[0])
        if len(parts) == 2 and parts[1]["tag"] != 0x05:
            p("timestamp-token-malformed", "AlgorithmIdentifier parameters must be absent or NULL")
        digest_oids.append(oid)
    encap_node = sd[2]
    if encap_node["tag"] != 0x30:
        p("timestamp-token-malformed", "EncapsulatedContentInfo must be a SEQUENCE")
    encap = der_children(data, encap_node)
    if len(encap) != 2:
        p("timestamp-token-malformed", "EncapsulatedContentInfo must have eContentType and eContent")
    e_content_type = der_oid_value(data, encap[0])
    if e_content_type != OID_TST_INFO:
        p("timestamp-content-type-invalid", "EncapsulatedContentInfo.eContentType must be id-ct-TSTInfo (%s), got %s" % (OID_TST_INFO, e_content_type))
    e_content_wrapper = encap[1]
    if e_content_wrapper["tag"] != 0xA0:
        p("timestamp-token-malformed", "EncapsulatedContentInfo.eContent must be [0] EXPLICIT")
    e_content_children = der_children(data, e_content_wrapper)
    if len(e_content_children) != 1 or e_content_children[0]["tag"] != 0x04:
        p("timestamp-token-malformed", "eContent must wrap exactly one OCTET STRING")
    e_content = der_content(data, e_content_children[0])
    if len(e_content) == 0:
        p("timestamp-token-malformed", "eContent (DER TSTInfo) must not be empty")

    # Optional certificates [0] / crls [1] are tolerated and ignored (no X.509 validation).
    cursor = 3
    while cursor < len(sd) and sd[cursor]["tag"] in (0xA0, 0xA1):
        cursor += 1
    if cursor != len(sd) - 1:
        p("timestamp-token-malformed", "SignedData must contain signerInfos after the optional certificates/crls")
    signer_infos_node = sd[cursor]
    if signer_infos_node["tag"] != 0x31:
        p("timestamp-token-malformed", "SignedData.signerInfos must be a SET")
    signer_infos = der_children(data, signer_infos_node)
    if len(signer_infos) != 1:
        p("timestamp-token-malformed", "exactly one SignerInfo is supported, found %d" % len(signer_infos))

    # --- SignerInfo ---
    signer_info = signer_infos[0]
    if signer_info["tag"] != 0x30:
        p("timestamp-token-malformed", "SignerInfo must be a SEQUENCE")
    si = der_children(data, signer_info)
    if len(si) < 5:
        p("timestamp-token-malformed", "SignerInfo is missing required fields")
    si_version = der_integer_small(data, si[0], "SignerInfo.version")
    if si_version not in (1, 3):
        p("timestamp-token-malformed", "SignerInfo.version must be 1 or 3")
    if si[1]["tag"] not in (0x30, 0x80):
        p("timestamp-token-malformed", "unsupported SignerIdentifier (expected issuerAndSerialNumber or subjectKeyIdentifier)")
    signer_digest_node = si[2]
    if signer_digest_node["tag"] != 0x30:
        p("timestamp-token-malformed", "SignerInfo.digestAlgorithm must be a SEQUENCE")
    signer_digest_parts = der_children(data, signer_digest_node)
    if len(signer_digest_parts) < 1 or len(signer_digest_parts) > 2:
        p("timestamp-token-malformed", "malformed SignerInfo.digestAlgorithm")
    signer_digest_oid = der_oid_value(data, signer_digest_parts[0])
    if signer_digest_oid != OID_SHA256:
        p("timestamp-unsupported-algorithm", "SignerInfo.digestAlgorithm must be SHA-256, got %s" % signer_digest_oid)
    if len(signer_digest_parts) == 2 and signer_digest_parts[1]["tag"] != 0x05:
        p("timestamp-token-malformed", "digestAlgorithm parameters must be absent or NULL")
    if signer_digest_oid not in digest_oids:
        p("timestamp-token-malformed", "SignedData.digestAlgorithms does not include the SignerInfo digest algorithm")
    si_cursor = 3
    signed_attrs_node = None
    if si_cursor < len(si) and si[si_cursor]["tag"] == 0xA0:
        signed_attrs_node = si[si_cursor]
        si_cursor += 1
    if len(si) < si_cursor + 2:
        p("timestamp-token-malformed", "SignerInfo is missing signatureAlgorithm or signature")
    signature_algorithm_node = si[si_cursor]
    signature_node = si[si_cursor + 1]
    si_cursor += 2
    if si_cursor < len(si):
        if len(si) != si_cursor + 1 or si[si_cursor]["tag"] != 0xA1:
            p("timestamp-token-malformed", "unexpected trailing field in SignerInfo")
    if signature_algorithm_node["tag"] != 0x30:
        p("timestamp-token-malformed", "SignerInfo.signatureAlgorithm must be a SEQUENCE")
    sig_alg_parts = der_children(data, signature_algorithm_node)
    if len(sig_alg_parts) < 1 or len(sig_alg_parts) > 2:
        p("timestamp-token-malformed", "malformed SignerInfo.signatureAlgorithm")
    signature_algorithm_oid = der_oid_value(data, sig_alg_parts[0])
    if signature_algorithm_oid == OID_ECDSA_WITH_SHA256:
        if len(sig_alg_parts) == 2:
            p("timestamp-token-malformed", "ecdsa-with-SHA256 AlgorithmIdentifier must not carry parameters")
        signature_algorithm = "ecdsa-with-SHA256"
    elif signature_algorithm_oid == OID_RSA_SHA256:
        if len(sig_alg_parts) == 2 and sig_alg_parts[1]["tag"] != 0x05:
            p("timestamp-token-malformed", "sha256WithRSAEncryption parameters must be absent or NULL")
        signature_algorithm = "sha256WithRSAEncryption"
    else:
        p("timestamp-unsupported-algorithm", "unsupported signature algorithm OID %s (supported: ecdsa-with-SHA256, sha256WithRSAEncryption)" % signature_algorithm_oid)
    if signature_node["tag"] != 0x04:
        p("timestamp-token-malformed", "SignerInfo.signature must be an OCTET STRING")
    signature_bytes = der_content(data, signature_node)
    if len(signature_bytes) == 0:
        p("timestamp-token-malformed", "SignerInfo.signature is empty")

    # --- eContent digest and signed attributes ---
    e_content_sha256 = hashlib.sha256(e_content).hexdigest()
    if signed_attrs_node is not None:
        attrs = der_children(data, signed_attrs_node)
        if len(attrs) == 0:
            p("timestamp-signed-attributes-invalid", "signedAttrs must contain at least one attribute")
        for index in range(1, len(attrs)):
            prev_bytes = data[attrs[index - 1]["start"]:attrs[index - 1]["end"]]
            cur_bytes = data[attrs[index]["start"]:attrs[index]["end"]]
            if prev_bytes > cur_bytes:
                p("timestamp-signed-attributes-invalid", "signedAttrs is not in DER SET OF order")
        message_digest = None
        content_type_oid = None
        message_digest_count = 0
        content_type_count = 0
        for attr in attrs:
            if attr["tag"] != 0x30:
                p("timestamp-signed-attributes-invalid", "signedAttrs entries must be Attribute SEQUENCEs")
            parts = der_children(data, attr)
            if len(parts) != 2:
                p("timestamp-signed-attributes-invalid", "Attribute must have attrType and attrValues")
            attr_type = der_oid_value(data, parts[0])
            values_node = parts[1]
            if values_node["tag"] != 0x31:
                p("timestamp-signed-attributes-invalid", "Attribute %s values must be a SET" % attr_type)
            values = der_children(data, values_node)
            if len(values) != 1:
                p("timestamp-signed-attributes-invalid", "Attribute %s must have exactly one value" % attr_type)
            value_node = values[0]
            if attr_type == OID_ATTR_CONTENT_TYPE:
                content_type_count += 1
                oid = der_oid_value(data, value_node)
                if oid != OID_TST_INFO:
                    p("timestamp-signed-attributes-invalid", "signedAttrs contentType must be id-ct-TSTInfo, got %s" % oid)
                content_type_oid = oid
            elif attr_type == OID_ATTR_MESSAGE_DIGEST:
                message_digest_count += 1
                digest_hex = der_octet_bytes(data, value_node).hex()
                if digest_hex != e_content_sha256:
                    p("timestamp-signed-attributes-invalid", "signedAttrs messageDigest does not equal SHA-256(eContent)")
                message_digest = digest_hex
        if content_type_count != 1:
            p("timestamp-signed-attributes-invalid", "signedAttrs must contain exactly one contentType attribute")
        if message_digest_count != 1:
            p("timestamp-signed-attributes-invalid", "signedAttrs must contain exactly one messageDigest attribute")
        # The signature is over the DER SET OF signedAttrs (tag 0x31), not [0] IMPLICIT.
        signed_bytes = b"\x31" + data[signed_attrs_node["start"] + 1:signed_attrs_node["cs"]] + data[signed_attrs_node["cs"]:signed_attrs_node["ce"]]
    else:
        message_digest = None
        content_type_oid = None
        signed_bytes = e_content

    # --- TSTInfo ---
    tst_info_node = der_read(e_content, 0, len(e_content))
    if tst_info_node["tag"] != 0x30:
        p("timestamp-tstinfo-invalid", "TSTInfo must be a SEQUENCE")
    if tst_info_node["end"] != len(e_content):
        p("timestamp-tstinfo-invalid", "trailing bytes after TSTInfo")
    tst = der_children(e_content, tst_info_node)
    if len(tst) < 5:
        p("timestamp-tstinfo-invalid", "TSTInfo is missing required fields")
    tst_version = der_integer_small(e_content, tst[0], "TSTInfo.version")
    if tst_version != 1:
        p("timestamp-tstinfo-invalid", "TSTInfo.version must be 1, got %d" % tst_version)
    policy = der_oid_value(e_content, tst[1])
    imprint_node = tst[2]
    if imprint_node["tag"] != 0x30:
        p("timestamp-tstinfo-invalid", "TSTInfo.messageImprint must be a SEQUENCE")
    imprint_parts = der_children(e_content, imprint_node)
    if len(imprint_parts) != 2:
        p("timestamp-tstinfo-invalid", "TSTInfo.messageImprint must have hashAlgorithm and hashedMessage")
    imprint_alg_node = imprint_parts[0]
    if imprint_alg_node["tag"] != 0x30:
        p("timestamp-tstinfo-invalid", "TSTInfo.messageImprint.hashAlgorithm must be a SEQUENCE")
    imprint_alg_parts = der_children(e_content, imprint_alg_node)
    if len(imprint_alg_parts) < 1 or len(imprint_alg_parts) > 2:
        p("timestamp-tstinfo-invalid", "malformed messageImprint hashAlgorithm")
    hash_algorithm_oid = der_oid_value(e_content, imprint_alg_parts[0])
    if hash_algorithm_oid != OID_SHA256:
        p("timestamp-unsupported-algorithm", "messageImprint hashAlgorithm must be SHA-256, got %s" % hash_algorithm_oid)
    if len(imprint_alg_parts) == 2 and imprint_alg_parts[1]["tag"] != 0x05:
        p("timestamp-tstinfo-invalid", "messageImprint hashAlgorithm parameters must be absent or NULL")
    hashed_message = der_octet_bytes(e_content, imprint_parts[1])
    if len(hashed_message) != 32:
        p("timestamp-tstinfo-invalid", "messageImprint.hashedMessage must be 32 bytes for SHA-256")
    serial_bytes = der_integer_unsigned_bytes(e_content, tst[3], "TSTInfo.serialNumber")
    if len(serial_bytes) == 0 or all(byte == 0 for byte in serial_bytes):
        p("timestamp-tstinfo-invalid", "TSTInfo.serialNumber must be a positive integer")
    if tst[4]["tag"] != 0x18:
        p("timestamp-tstinfo-invalid", "TSTInfo.genTime must be a GeneralizedTime")
    gen = der_generalized_time_value(e_content, tst[4])
    return {
        "version": 1,
        "policy": policy,
        "hashedMessage": hashed_message.hex(),
        "serialNumber": serial_bytes.hex(),
        "genTime": gen["iso"],
        "genTimeMs": gen["ms"],
        "signatureAlgorithm": signature_algorithm,
        "signedAttributesPresent": signed_attrs_node is not None,
        "messageDigest": message_digest,
        "contentTypeOid": content_type_oid,
        "eContentSha256": e_content_sha256,
        "signatureBytes": signature_bytes,
        "signedBytes": signed_bytes,
    }


def _der_ecdsa_signature_to_raw(signature):
    """Convert DER ECDSA-Sig-Value to 64-byte r||s, or None."""
    try:
        node = der_read(signature, 0, len(signature))
        if node["tag"] != 0x30 or node["end"] != len(signature):
            return None
        parts = der_children(signature, node)
        if len(parts) != 2:
            return None
        r = der_integer_unsigned_bytes(signature, parts[0], "r")
        s = der_integer_unsigned_bytes(signature, parts[1], "s")
        # DER INTEGERs are signed: a positive r/s whose top bit is set carries one
        # sign-padding 0x00 byte. Drop it (minimality was already enforced above).
        if len(r) > 1 and r[0] == 0x00:
            r = r[1:]
        if len(s) > 1 and s[0] == 0x00:
            s = s[1:]
        if len(r) > 32 or len(s) > 32:
            return None
        if all(byte == 0 for byte in r) or all(byte == 0 for byte in s):
            return None
        return b"\x00" * (32 - len(r)) + r + b"\x00" * (32 - len(s)) + s
    except DerError:
        return None


def _verify_timestamp_token_signature(info, tsa_key):
    """Returns (ok, code or None). code is 'key-invalid' or 'signature-invalid'."""
    if tsa_key is None or tsa_key.get("problem") is not None:
        return False, "key-invalid"
    if info["signatureAlgorithm"] == "ecdsa-with-SHA256":
        if tsa_key.get("kind") != "p256":
            return False, "key-invalid"
        raw = _der_ecdsa_signature_to_raw(info["signatureBytes"])
        if raw is None:
            return False, "signature-invalid"
        if not p256_verify(tsa_key["x"], tsa_key["y"], info["signedBytes"], raw):
            return False, "signature-invalid"
        return True, None
    if tsa_key.get("kind") != "rsa":
        return False, "key-invalid"
    if not rsa_pkcs1_v15_sha256_verify(tsa_key["n"], tsa_key["e"], info["signedBytes"], info["signatureBytes"]):
        return False, "signature-invalid"
    return True, None


def verify_timestamp_evidence(receipt, evidence, tsa_key, now_ms, issues):
    """Verify timestamp evidence against the receipt and the pinned TSA key (mirrors
    verifyReceiptTimestamp). Evidence-level issues: code `timestamp-invalid`, message
    `[<underlying-code>] <message>`, path `timestamp.<underlying path>`. Returns ok."""
    errors = []

    def add_ts(code, message, path=None):
        full_path = ("timestamp." + path) if path else "timestamp"
        errors.append({"code": "timestamp-invalid", "message": "[%s] %s" % (code, message), "path": full_path})

    # Evidence shape.
    evidence_digest = None
    token_bytes = None
    if not isinstance(evidence, dict):
        add_ts("invalid-timestamp-evidence", "timestamp evidence must be an object")
    else:
        if not _num_eq(evidence.get("timestampVersion"), 1):
            add_ts("timestamp-unsupported-version", "unsupported timestamp evidence version (this verifier implements 1)", "timestampVersion")
        if not is_sha256_hex(evidence.get("receiptDigest")):
            add_ts("timestamp-malformed", "receiptDigest must be 64 lowercase hex characters", "receiptDigest")
        else:
            evidence_digest = evidence["receiptDigest"]
        token_text = evidence.get("token")
        if not isinstance(token_text, str):
            add_ts("timestamp-malformed", "token must be standard base64 of the DER TimeStampToken", "token")
        else:
            decoded = b64_standard_decode_strict(token_text)
            if decoded is None or len(decoded) == 0:
                add_ts("timestamp-malformed", "token must be non-empty standard base64", "token")
            else:
                token_bytes = decoded
    if token_bytes is not None and len(token_bytes) > MAX_TIMESTAMP_TOKEN_BYTES:
        add_ts("timestamp-token-malformed", "timestamp token is too large")
        token_bytes = None

    # Receipt digest and its binding to evidence.receiptDigest.
    computed_digest = None
    if not isinstance(receipt, dict):
        add_ts("timestamp-receipt-invalid", "receipt must be a receipt or receipt-body object", "receipt")
    else:
        try:
            computed_digest = receipt_digest_of(receipt)
        except CanonicalJsonError:
            add_ts("timestamp-receipt-invalid", "receipt is not canonicalizable JSON data", "receipt")
    if computed_digest is not None and evidence_digest is not None and computed_digest != evidence_digest:
        add_ts("timestamp-receipt-digest-mismatch", "evidence.receiptDigest does not equal receiptDigest(receipt)", "receiptDigest")

    # Token structure, imprint and signature.
    key_usable = tsa_key is not None and tsa_key.get("problem") is None and tsa_key.get("kind") in ("p256", "rsa")
    if token_bytes is not None:
        expected_imprint = sha256_hex_text(evidence_digest) if evidence_digest is not None else None
        info = None
        try:
            info = parse_timestamp_token(token_bytes)
        except TimestampProblem as exc:
            add_ts(exc.code, exc.message)
        if info is not None:
            if expected_imprint is not None and info["hashedMessage"] != expected_imprint:
                add_ts("timestamp-imprint-mismatch", "token messageImprint does not match the expected digest", "tstInfo.messageImprint.hashedMessage")
            if key_usable:
                good, reason = _verify_timestamp_token_signature(info, tsa_key)
                if not good:
                    if reason == "key-invalid":
                        add_ts("timestamp-key-invalid", "TSA public key does not match the token signature algorithm or is not usable", "tsaPublicKeyJwk")
                    else:
                        add_ts("timestamp-signature-invalid", "timestamp token signature did not verify with the pinned TSA key", "signature")
            if now_ms is not None and info["genTimeMs"] > now_ms:
                add_ts("timestamp-gen-time-in-future", "token genTime is in the future relative to the evaluation time", "tstInfo.genTime")

    issues.errors.extend(errors)
    return len(errors) == 0




# ======================================================================================
# Evidence Pack verification
# ======================================================================================
def compute_evidence_id(action, params_fingerprint_value, supply_digest):
    return fingerprint({
        "action": action,
        "paramsFingerprint": params_fingerprint_value,
        "supplyDigest": supply_digest,
    })


def _v1_option_errors(options, issues):
    """Validate options shared by v1/v2 (issuer/approver keys, key-id expectations, now,
    expectedParams, requireApproval, requireSupplyVerdict). Returns (ok, issuer_key, approver_key)."""
    issuer_key = options.get("issuer_key")
    if issuer_key is None:
        issues.add("issuer-key-missing", "issuerPublicKeyJwk is required (pinned issuer public key)", "issuer-key")
    elif issuer_key.get("problem") is not None or issuer_key.get("kind") != "p256":
        issues.add("issuer-key-invalid", "issuerPublicKeyJwk is not a P-256 EC public JWK"
                   + (" (%s)" % issuer_key["problem"] if issuer_key.get("problem") else ""), "issuer-key")
    approver_key = options.get("approver_key")
    if approver_key is not None and (approver_key.get("problem") is not None or approver_key.get("kind") != "p256"):
        issues.add("approver-key-invalid", "approverPublicKeyJwk is not a P-256 EC public JWK"
                   + (" (%s)" % approver_key["problem"] if approver_key.get("problem") else ""), "approver-key")
    for name in ("expected_issuer_key_id", "expected_approver_key_id"):
        value = options.get(name)
        if value is not None and not is_nonempty_string(value):
            issues.add("invalid-options", "%s must be a non-empty string when provided" % name, name)
    if options.get("require_approval") is not None and not isinstance(options.get("require_approval"), bool):
        issues.add("invalid-options", "requireApproval must be a boolean when provided", "require-approval")
    verdict_policy = options.get("require_supply_verdict")
    if verdict_policy is not None and verdict_policy not in ("pass", "any"):
        issues.add("invalid-options", 'requireSupplyVerdict must be "pass" or "any" when provided', "require-supply-verdict")
    now_ms = options.get("now_ms")
    if not (isinstance(now_ms, int) and not isinstance(now_ms, bool) and now_ms >= 0):
        issues.add("invalid-options", "now must be a valid time", "now")
    if "expected_params" in options:
        if try_fingerprint(options["expected_params"]) is None:
            issues.add("invalid-options", "expectedParams must be unambiguous JSON data", "expectedParams")
    return (len(issues.errors) == 0), issuer_key, approver_key


def _assurance_v1(checks, all_ok):
    return {
        "selfConsistent": all_ok,
        "supplySigned": False,
        "guardAnchored": False,
        "witnessed": False,
        "timestamped": False,
    }


def _verify_pack_v1(pack, options):
    checks = {
        "supply": False, "evidenceId": False, "guardAudit": False, "guardRoot": False,
        "guardEvent": False, "receipt": False, "receiptAnchor": False,
    }
    issues = Issues()
    evidence_id = None

    def finish():
        all_ok = all(checks.values()) and not issues.errors
        result = {
            "ok": all_ok, "evidenceVersion": 1, "checks": checks, "errors": issues.errors,
            "verifier": VERIFIER_NAME, "verifierVersion": VERIFIER_VERSION,
            "assurance": _assurance_v1(checks, all_ok),
        }
        if evidence_id is not None:
            result["evidenceId"] = evidence_id
        return result

    try:
        ok_options, issuer_key, approver_key = _v1_option_errors(options, issues)
        if not ok_options or issuer_key is None:
            return finish()

        if not isinstance(pack, dict):
            issues.add("invalid-pack", "evidence pack must be a JSON object")
            return finish()
        for key in pack:
            if key not in PACK_KEYS_V1:
                issues.add("invalid-pack", 'unknown top-level evidence pack member "%s"' % (key,), key)
        if "evidenceVersion" not in pack:
            issues.add("invalid-pack", "evidenceVersion is required (this verifier implements version 1)", "evidenceVersion")
        elif not _num_eq(pack.get("evidenceVersion"), 1):
            issues.add("unsupported-version", "unsupported evidence pack version; this verifier implements version 1", "evidenceVersion")
        if issues.errors:
            return finish()

        require_verdict = options.get("require_supply_verdict") or "pass"
        supply_ok, supply_digest = verify_supply(pack.get("supply"), require_verdict, 1, issues)
        checks["supply"] = supply_ok

        receipt = pack.get("receipt")
        receipt_action = read_receipt_action(receipt)
        pack_evidence_id = pack.get("evidenceId")
        if not is_sha256_hex(pack_evidence_id):
            issues.add("evidence-id-invalid", "evidenceId must be 64 lowercase hex characters", "evidenceId")
        elif receipt_action is None or supply_digest is None:
            issues.add(
                "evidence-id-invalid",
                "evidenceId cannot be recomputed: receipt.body.action or supply.attestationDigest is missing or malformed",
                "evidenceId",
            )
        else:
            computed = compute_evidence_id(receipt_action["action"], receipt_action["paramsFingerprint"], supply_digest)
            if computed == pack_evidence_id:
                checks["evidenceId"] = True
                evidence_id = computed
            else:
                issues.add("evidence-id-mismatch", "evidenceId does not equal sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }))", "evidenceId")

        verify_guard_and_event(pack.get("guard"), 1, pack_evidence_id, receipt, checks, issues)

        receipt_options = {
            "issuer_key": issuer_key,
            "approver_key": approver_key,
            "now_ms": options["now_ms"],
            "require_approval": options.get("require_approval"),
            "expected_issuer_key_id": options.get("expected_issuer_key_id"),
            "expected_approver_key_id": options.get("expected_approver_key_id"),
        }
        if "expected_params" in options:
            receipt_options["expected_params"] = options["expected_params"]
        receipt_ok, _receipt_digest = verify_receipt(receipt, receipt_options, issues)
        checks["receipt"] = receipt_ok

        guard = pack.get("guard")
        guard_root = guard.get("root") if isinstance(guard, dict) and is_sha256_hex(guard.get("root")) else None
        receipt_body = receipt.get("body") if isinstance(receipt, dict) and isinstance(receipt.get("body"), dict) else None
        audit_anchor = receipt_body.get("auditAnchor") if receipt_body is not None and is_sha256_hex(receipt_body.get("auditAnchor")) else None
        if guard_root is not None and audit_anchor is not None and audit_anchor == guard_root:
            checks["receiptAnchor"] = True
        else:
            issues.add("receipt-anchor-mismatch", "receipt.body.auditAnchor must be a 64-hex digest equal to guard.root", "receipt.body.auditAnchor")
        return finish()
    except Exception:  # pragma: no cover - defensive: verification never raises
        issues.add("internal-error", "evidence pack verification failed unexpectedly")
        return finish()


def _verify_pack_v2(pack, options):
    checks = {
        "structure": False, "supply": False, "supplySignature": False, "evidenceId": False,
        "guardAudit": False, "guardRoot": False, "guardAnchor": False, "guardEvent": False,
        "receipt": False, "receiptAnchor": False, "witnessQuorum": False, "timestamp": False,
        "timestampPresent": False,
    }
    issues = Issues()
    evidence_id = None
    witness_info = {"threshold": 0, "distinct": 0, "keyIds": []}

    def finish():
        ok = all(value for name, value in checks.items() if name != "timestampPresent") and not issues.errors
        self_consistent = (
            checks["structure"] and checks["supply"] and checks["evidenceId"] and checks["guardAudit"]
            and checks["guardRoot"] and checks["guardEvent"] and checks["receipt"] and checks["receiptAnchor"]
        )
        assurance = {
            "selfConsistent": self_consistent,
            "supplySigned": checks["supplySignature"],
            "guardAnchored": checks["guardAnchor"],
            "witnessed": checks["witnessQuorum"],
            "timestamped": checks["timestampPresent"] and checks["timestamp"],
            "witnesses": witness_info,
        }
        result = {
            "ok": ok, "evidenceVersion": 2, "checks": checks, "errors": issues.errors,
            "verifier": VERIFIER_NAME, "verifierVersion": VERIFIER_VERSION,
            "assurance": assurance, "timestampPresent": checks["timestampPresent"],
        }
        if evidence_id is not None:
            result["evidenceId"] = evidence_id
        return result

    try:
        ok_options, issuer_key, approver_key = _v1_option_errors(options, issues)
        _ = ok_options

        # v2-only required options (fail closed before pack checks).
        supply_key = options.get("supply_key")
        if supply_key is None:
            issues.add("supply-key-missing", "supplyPublicKeyJwk is required for evidenceVersion 2 (pinned Ed25519 public key of the supply attestation)", "supplyPublicKeyJwk")
        elif supply_key.get("problem") is not None or supply_key.get("kind") != "ed25519":
            issues.add("supply-key-invalid", "supplyPublicKeyJwk is not a usable Ed25519 OKP public JWK", "supplyPublicKeyJwk")
        guard_key = options.get("guard_key")
        if guard_key is None:
            issues.add("guard-key-missing", "guardPublicKeyJwk is required for evidenceVersion 2 (pinned P-256 public key that signed guard.anchor)", "guardPublicKeyJwk")
        elif guard_key.get("problem") is not None or guard_key.get("kind") != "p256":
            issues.add("guard-key-invalid", "guardPublicKeyJwk is not a P-256 EC public JWK", "guardPublicKeyJwk")
        witness_keys = options.get("witness_keys")
        if witness_keys is None:
            issues.add("witness-keys-missing", "witnessKeys is required for evidenceVersion 2 (pinned witness keys keyed by witness.keyId)", "witnessKeys")
        else:
            for key_id, record in witness_keys.items():
                if not isinstance(key_id, str) or not key_id:
                    issues.add("witness-key-invalid", "witnessKeys has an empty or non-string keyId", "witnessKeys")
                elif record.get("problem") is not None or record.get("kind") != "p256":
                    issues.add("witness-key-invalid", "witnessKeys[%r] is not a usable P-256 public JWK" % (key_id,), "witnessKeys." + str(key_id))
        threshold = options.get("witness_threshold")
        if threshold is None:
            issues.add("witness-threshold-invalid", "witnessThreshold is required for evidenceVersion 2 (integer >= 1)", "witnessThreshold")
        elif not (isinstance(threshold, int) and not isinstance(threshold, bool) and threshold >= 1):
            issues.add("witness-threshold-invalid", "witnessThreshold must be an integer >= 1", "witnessThreshold")
            threshold = None
        tsa_key_option = options.get("tsa_key")
        if tsa_key_option is not None and (tsa_key_option.get("problem") is not None or tsa_key_option.get("kind") not in ("p256", "rsa")):
            issues.add("tsa-key-invalid", "tsaPublicKeyJwk is not a usable EC P-256 or RSA public JWK", "tsaPublicKeyJwk")
        for name in ("expected_supply_key_id", "expected_guard_key_id"):
            value = options.get(name)
            if value is not None and not is_nonempty_string(value):
                issues.add("invalid-options", "%s must be a non-empty string when provided" % name, name)
        if issues.errors or issuer_key is None or supply_key is None or guard_key is None or witness_keys is None or threshold is None:
            return finish()

        # ---------- v2 envelope (strict top-level members, required members, container types) ----------
        if not isinstance(pack, dict):
            issues.add("invalid-pack", "evidence pack must be a JSON object")
            return finish()
        envelope_ok = True
        for key in pack:
            if key not in PACK_KEYS_V2:
                envelope_ok = False
                issues.add("invalid-pack", 'unknown top-level evidence pack member "%s"' % (key,), key)
        for key in ("evidenceVersion", "evidenceId", "supply", "guard", "receipt", "witnesses"):
            if key not in pack:
                envelope_ok = False
                issues.add("invalid-pack", 'evidenceVersion 2 pack requires "%s"' % (key,), key)
        if "evidenceId" in pack and not is_sha256_hex(pack.get("evidenceId")):
            envelope_ok = False
            issues.add("invalid-pack", "evidenceId must be 64 lowercase hex characters", "evidenceId")
        if "supply" in pack and not isinstance(pack.get("supply"), dict):
            envelope_ok = False
            issues.add("invalid-pack", "supply must be an object (signed agent-supply Supply Attestation)", "supply")
        if "guard" in pack and not isinstance(pack.get("guard"), dict):
            envelope_ok = False
            issues.add("invalid-pack", "guard must be an object with audit, root and anchor", "guard")
        if "receipt" in pack and not isinstance(pack.get("receipt"), dict):
            envelope_ok = False
            issues.add("invalid-pack", "receipt must be an object", "receipt")
        if "witnesses" in pack and not isinstance(pack.get("witnesses"), list):
            envelope_ok = False
            issues.add("invalid-pack", "witnesses must be an array of evidence witness statements", "witnesses")
        if "timestamp" in pack and not isinstance(pack.get("timestamp"), dict):
            envelope_ok = False
            issues.add("invalid-pack", "timestamp must be a timestampVersion 1 timestamp evidence object when present", "timestamp")
        checks["structure"] = envelope_ok
        checks["timestampPresent"] = "timestamp" in pack

        # ---------- (a) supply + signed supply attestation ----------
        require_verdict = options.get("require_supply_verdict") or "pass"
        supply = pack.get("supply")
        supply_ok, supply_digest = verify_supply(supply, require_verdict, 2, issues)
        checks["supply"] = supply_ok
        checks["supplySignature"] = verify_supply_signature(supply, supply_key, options, issues)

        # ---------- (b) evidenceId ----------
        receipt = pack.get("receipt")
        receipt_action = read_receipt_action(receipt)
        pack_evidence_id = pack.get("evidenceId")
        if not is_sha256_hex(pack_evidence_id):
            issues.add("evidence-id-invalid", "evidenceId must be 64 lowercase hex characters", "evidenceId")
        elif receipt_action is None or supply_digest is None:
            issues.add(
                "evidence-id-invalid",
                "evidenceId cannot be recomputed: receipt.body.action or supply.attestationDigest is missing or malformed",
                "evidenceId",
            )
        else:
            computed = compute_evidence_id(receipt_action["action"], receipt_action["paramsFingerprint"], supply_digest)
            if computed == pack_evidence_id:
                checks["evidenceId"] = True
                evidence_id = computed
            else:
                issues.add("evidence-id-mismatch", "evidenceId does not equal sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }))", "evidenceId")

        # ---------- (c) strict guard chain + root + anchor, (d) executed event ----------
        guard = pack.get("guard")
        verify_guard_and_event(guard, 2, pack_evidence_id, receipt, checks, issues, options)

        # ---------- (e) receipt ----------
        receipt_options = {
            "issuer_key": issuer_key,
            "approver_key": approver_key,
            "now_ms": options["now_ms"],
            "require_approval": options.get("require_approval"),
            "expected_issuer_key_id": options.get("expected_issuer_key_id"),
            "expected_approver_key_id": options.get("expected_approver_key_id"),
        }
        if "expected_params" in options:
            receipt_options["expected_params"] = options["expected_params"]
        receipt_ok, _receipt_digest = verify_receipt(receipt, receipt_options, issues)
        checks["receipt"] = receipt_ok

        # ---------- receipt anchor ----------
        guard_root = guard.get("root") if isinstance(guard, dict) and is_sha256_hex(guard.get("root")) else None
        receipt_body = receipt.get("body") if isinstance(receipt, dict) and isinstance(receipt.get("body"), dict) else None
        audit_anchor = receipt_body.get("auditAnchor") if receipt_body is not None and is_sha256_hex(receipt_body.get("auditAnchor")) else None
        if guard_root is not None and audit_anchor is not None and audit_anchor == guard_root:
            checks["receiptAnchor"] = True
        else:
            issues.add("receipt-anchor-mismatch", "receipt.body.auditAnchor must be a 64-hex digest equal to guard.root", "receipt.body.auditAnchor")

        # ---------- (f) independent witness quorum ----------
        # Expected head values come from the PACK FIELDS, not from the verification results:
        # expectedReceiptDigest is receiptDigest(pack.receipt) even when the receipt itself
        # failed verification (mirrors the TS evidence verifier).
        supply_record = pack.get("supply") if isinstance(pack.get("supply"), dict) else None
        guard_record = pack.get("guard") if isinstance(pack.get("guard"), dict) else None
        expected_receipt_digest = None
        if "receipt" in pack:
            try:
                expected_receipt_digest = receipt_digest_of(receipt)
            except (CanonicalJsonError, TypeError, ValueError):
                expected_receipt_digest = None
        expected = {
            "evidenceId": pack.get("evidenceId") if is_sha256_hex(pack.get("evidenceId")) else None,
            "supplyDigest": supply_record.get("attestationDigest") if supply_record is not None and is_sha256_hex(supply_record.get("attestationDigest")) else None,
            "guardRoot": guard_record.get("root") if guard_record is not None and is_sha256_hex(guard_record.get("root")) else None,
            "receiptDigest": expected_receipt_digest,
        }
        witness_info = {"threshold": threshold, "distinct": 0, "keyIds": []}
        witnesses = pack.get("witnesses")
        if not isinstance(witnesses, list) or len(witnesses) == 0:
            issues.add(
                "evidence-witness-quorum-failed",
                "witnesses must be a non-empty array of evidence witness statements (a witness quorum is required for evidenceVersion 2)",
                "witnesses",
            )
        elif any(expected[field] is None for field in ("evidenceId", "supplyDigest", "guardRoot", "receiptDigest")):
            issues.add(
                "evidence-witness-quorum-failed",
                "witness quorum cannot be evaluated: pack evidenceId, supply.attestationDigest, guard.root or receiptDigest is missing or malformed",
                "witnesses",
            )
        else:
            quorum_ok, quorum_info = verify_witness_quorum(
                witnesses, expected, witness_keys, threshold, options.get("now_ms"), issues,
            )
            witness_info = quorum_info
            checks["witnessQuorum"] = quorum_ok

        # ---------- (g) optional timestamp evidence ----------
        if "timestamp" not in pack:
            checks["timestamp"] = True
            checks["timestampPresent"] = False
        else:
            checks["timestampPresent"] = True
            tsa_key = options.get("tsa_key")
            if tsa_key is None:
                checks["timestamp"] = False
                issues.add("tsa-key-missing", "tsaPublicKeyJwk is required to verify pack.timestamp (timestamp evidence is present)", "tsaPublicKeyJwk")
            else:
                checks["timestamp"] = verify_timestamp_evidence(receipt, pack.get("timestamp"), tsa_key, options.get("now_ms"), issues)
        return finish()
    except Exception:  # pragma: no cover - defensive: verification never raises
        issues.add("internal-error", "evidence pack verification failed unexpectedly")
        return finish()




def verify_evidence_pack(pack, options):
    """Verify an Evidence Pack (v1 or v2). Never raises for malformed pack data.

    `options` keys: issuer_key, approver_key?, supply_key?, guard_key?, tsa_key?,
    witness_keys? (dict keyId -> parsed key), witness_threshold?, now_ms, require_approval?,
    expected_params? (presence = expected), require_supply_verdict?, expected_*_key_id?.
    """
    try:
        if not isinstance(options, dict):
            options = {}
        if isinstance(pack, dict) and _num_eq(pack.get("evidenceVersion"), 2):
            return _verify_pack_v2(pack, options)
        return _verify_pack_v1(pack, options)
    except Exception:  # pragma: no cover - defensive: verification never raises
        return {
            "ok": False, "evidenceVersion": 0, "checks": {},
            "errors": [{"code": "internal-error", "message": "evidence pack verification failed unexpectedly"}],
            "verifier": VERIFIER_NAME, "verifierVersion": VERIFIER_VERSION,
        }


# ======================================================================================
# CLI
# ======================================================================================
EXIT_OK = 0
EXIT_VERIFICATION_FAILED = 1
EXIT_USAGE = 2


def _parse_witness_key_args(values):
    witness_keys = {}
    for entry in values or []:
        if "=" not in entry:
            raise KeyFileError("--witness-key must be KEYID=FILE")
        key_id, path = entry.split("=", 1)
        if not key_id or not path:
            raise KeyFileError("--witness-key must be KEYID=FILE with a non-empty key id and file")
        if key_id in witness_keys:
            raise KeyFileError("duplicate --witness-key for key id %r" % (key_id,))
        witness_keys[key_id] = load_key_file(path)
    return witness_keys


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="verify_evidence_pack.py",
        description=(
            "Independent stdlib-only verifier for Omni Evidence Packs (evidenceVersion 1 and 2). "
            "Same author as the TypeScript reference implementation: a cross-language consistency "
            "check, not a third-party audit. Only public keys are read; no network access."
        ),
        epilog=(
            "Exit codes: 0 = verification ok; 1 = verification failed (ok:false); 2 = usage/IO error. "
            "Key files: public JWK JSON, a wrapper with publicKeyJwk, or agent-supply's public key file "
            "(public_key -> Ed25519). See README.md for formats."
        ),
    )
    parser.add_argument("pack", metavar="PACK.json", help="evidence pack JSON file")
    parser.add_argument("--issuer-key", required=True, metavar="FILE", help="pinned issuer public key (P-256)")
    parser.add_argument("--approver-key", metavar="FILE", help="pinned approver public key (P-256); required when the receipt embeds an approval")
    parser.add_argument("--supply-key", metavar="FILE", help="pinned supply public key (Ed25519); v2 only")
    parser.add_argument("--guard-key", metavar="FILE", help="pinned guard anchor public key (P-256); v2 only")
    parser.add_argument(
        "--witness-key", action="append", default=[], metavar="KEYID=FILE",
        help="pinned witness public key (P-256) for witness.keyId KEYID; repeatable; v2 only",
    )
    parser.add_argument("--witness-threshold", type=int, metavar="N", help="witness quorum threshold (integer >= 1); v2 only")
    parser.add_argument("--tsa-key", metavar="FILE", help="pinned TSA public key (P-256 or RSA); required when the pack carries timestamp evidence")
    parser.add_argument("--now", metavar="ISO", help="evaluation time (ISO-8601 or epoch ms); defaults to the current clock")
    parser.add_argument("--require-approval", action="store_true", help="fail when the receipt embeds no approval attestation")
    parser.add_argument("--expected-params", metavar="FILE", help="JSON file with the expected parameters; receipt paramsFingerprint must match")
    parser.add_argument("--json", action="store_true", dest="json_output", help="print exactly one JSON result object on stdout")
    parser.add_argument("--expect-version", choices=("1", "2"), metavar="{1,2}", help="require the pack's evidenceVersion to equal this value")
    return parser


def _print_human(result, out):
    out.write("verifier: %s %s\n" % (result.get("verifier"), result.get("verifierVersion")))
    out.write("evidenceVersion: %s\n" % result.get("evidenceVersion"))
    out.write("ok: %s\n" % ("true" if result.get("ok") else "false"))
    if result.get("evidenceId"):
        out.write("evidenceId: %s\n" % result["evidenceId"])
    for name, value in result.get("checks", {}).items():
        out.write("  %-18s %s\n" % (name, "true" if value else "false"))
    for name, value in result.get("assurance", {}).items():
        if isinstance(value, dict):
            out.write("  assurance.%-9s %s\n" % (name, json.dumps(value, sort_keys=True)))
        else:
            out.write("  assurance.%-9s %s\n" % (name, "true" if value else "false"))
    if result.get("errors"):
        out.write("errors (%d):\n" % len(result["errors"]))
        for item in result["errors"]:
            path = (" @ " + item["path"]) if item.get("path") else ""
            out.write("  [%s]%s %s\n" % (item.get("code"), path, item.get("message")))
    else:
        out.write("errors: none\n")


def main(argv=None):
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse exits 2 on usage errors, 0 on --help
        return int(exc.code) if exc.code is not None else EXIT_USAGE
    try:
        now_ms = parse_now_input(args.now)
    except ValueError as exc:
        parser.error("--now: %s" % (exc,))
    try:
        pack = load_pack_file(args.pack)
        issuer_key = load_key_file(args.issuer_key)
        approver_key = load_key_file(args.approver_key) if args.approver_key else None
        supply_key = load_key_file(args.supply_key) if args.supply_key else None
        guard_key = load_key_file(args.guard_key) if args.guard_key else None
        tsa_key = load_key_file(args.tsa_key) if args.tsa_key else None
        witness_keys = _parse_witness_key_args(args.witness_key) if args.witness_key else None
        options = {
            "issuer_key": issuer_key,
            "approver_key": approver_key,
            "supply_key": supply_key,
            "guard_key": guard_key,
            "tsa_key": tsa_key,
            "witness_keys": witness_keys,
            "witness_threshold": args.witness_threshold,
            "now_ms": now_ms,
            "require_approval": bool(args.require_approval),
            "require_supply_verdict": "pass",
        }
        if args.expected_params:
            try:
                with open(args.expected_params, "r", encoding="utf-8") as handle:
                    text = handle.read()
            except OSError as exc:
                raise KeyFileError("cannot read expected params %s: %s" % (args.expected_params, exc))
            try:
                options["expected_params"] = parse_json_text(text)
            except JsonInputError as exc:
                raise KeyFileError("%s: %s" % (args.expected_params, exc))
    except KeyFileError as exc:
        sys.stderr.write("verify_evidence_pack.py: error: %s\n" % (exc,))
        return EXIT_USAGE

    result = verify_evidence_pack(pack, options)
    if args.expect_version is not None:
        wanted = int(args.expect_version)
        actual = result.get("evidenceVersion")
        if actual != wanted:
            result["ok"] = False
            result["errors"] = list(result.get("errors", [])) + [{
                "code": "unsupported-version",
                "message": "pack evidenceVersion is %r but --expect-version %d was requested" % (actual, wanted),
                "path": "evidenceVersion",
            }]
            for name in result.get("checks", {}):
                result["checks"][name] = False
            if isinstance(result.get("assurance"), dict):
                for name in ("selfConsistent", "supplySigned", "guardAnchored", "witnessed", "timestamped"):
                    if name in result["assurance"]:
                        result["assurance"][name] = False

    if args.json_output:
        # One JSON object on stdout, deterministic key order.
        try:
            text = json.dumps(result, ensure_ascii=False, sort_keys=True)
            text.encode("utf-8")
        except (TypeError, ValueError, UnicodeEncodeError):
            text = json.dumps(result, ensure_ascii=True, sort_keys=True)
        sys.stdout.write(text + "\n")
        sys.stdout.flush()
    else:
        try:
            _print_human(result, sys.stdout)
        except UnicodeEncodeError:  # pragma: no cover - legacy Windows console
            _print_human(result, sys.stdout)
    return EXIT_OK if result.get("ok") is True else EXIT_VERIFICATION_FAILED


if __name__ == "__main__":
    sys.exit(main())
