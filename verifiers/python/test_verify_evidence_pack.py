#!/usr/bin/env python3
"""Tests for the stdlib-only Omni Evidence Pack verifier.

Pure-stdlib `unittest` (no pytest, no third-party packages, no network). Run with:

    python -m unittest discover -s verifiers/python -p 'test_*.py' -v

Fixture discovery:
  * v1: `omni-receipt/vectors/evidence-v1/` (committed fixture with test-only keys),
  * v2: `omni-receipt/vectors/evidence-v2/` if present, else the demo's runtime output
    `omni-evidence-demo/out/` (which also contains private test-only keys, allowing the
    re-sign tamper cases to run); `OMNI_RECEIPT_DIR` / `OMNI_EVIDENCE_V2_DIR` override.
The committed v1/v2 fixtures are TEST-ONLY data. This test file commits no private keys
of its own: the only key material embedded here is public test-vector data (RFC 8032 test
vectors and contract vector B). Re-sign tamper tests only use private test-only keys that
the sibling fixture commits (or the demo generates at runtime under the git-ignored out/
directory), and are skipped when those are absent.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import verify_evidence_pack as v  # noqa: E402

DEMO_ROOT = HERE.parents[1]
SCRIPT = HERE / "verify_evidence_pack.py"
NOW_V1 = "2026-12-17T00:01:00.000Z"


# ======================================================================================
# Fixture / key discovery
# ======================================================================================
def find_receipt_dir():
    candidates = []
    env = os.environ.get("OMNI_RECEIPT_DIR")
    if env:
        candidates.append(Path(env))
    candidates.extend([
        DEMO_ROOT.parent / "omni-receipt",
        DEMO_ROOT / "_deps" / "omni-receipt",
        DEMO_ROOT / ".." / "omni-receipt",
    ])
    for candidate in candidates:
        try:
            if (candidate / "vectors" / "evidence-v1" / "evidence-pack.json").is_file():
                return candidate.resolve()
        except OSError:
            continue
    return None


def find_v2_fixture():
    """Directory with an evidence pack, keys/ and (optionally) tampered/."""
    candidates = []
    env = os.environ.get("OMNI_EVIDENCE_V2_DIR")
    if env:
        candidates.append(Path(env))
    receipt_dir = find_receipt_dir()
    if receipt_dir is not None:
        candidates.append(receipt_dir / "vectors" / "evidence-v2")
    candidates.append(DEMO_ROOT / "out")
    for candidate in candidates:
        try:
            if not candidate.is_dir() or not (candidate / "keys").is_dir():
                continue
            for name in ("evidence-pack.json", "evidence-pack-v2.json", "pack.json"):
                if (candidate / name).is_file():
                    return candidate.resolve(), candidate / name
            packs = sorted(p for p in candidate.glob("*.json") if "pack" in p.name.lower())
            if packs:
                return candidate.resolve(), packs[0]
        except OSError:
            continue
    return None, None


def _read_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def load_public_key_records(keys_dir):
    """Public key records from a fixture keys/ directory (wrappers, raw JWKs, agent-supply .pub)."""
    records = []
    for path in sorted(Path(keys_dir).iterdir()):
        if not path.is_file() or path.suffix not in (".json", ".pub"):
            continue
        try:
            obj = _read_json(path)
        except (OSError, ValueError):
            continue
        if not isinstance(obj, dict) or "privateKeyJwk" in obj or "private_key" in obj:
            continue
        if isinstance(obj.get("publicKeyJwk"), dict):
            candidate = obj["publicKeyJwk"]
        elif isinstance(obj.get("public_key"), str):
            candidate = {"kty": "OKP", "crv": "Ed25519", "x": obj["public_key"]}
        elif "kty" in obj:
            candidate = obj
        else:
            continue
        record = v.parse_public_key(candidate)
        if record.get("problem"):
            continue
        record = dict(record)
        record["file"] = path
        record["meta"] = obj
        records.append(record)
    return records


def _find_sig_key(records, message, signature_b64):
    if not isinstance(signature_b64, str):
        return None
    signature = v.b64url_decode_strict(signature_b64)
    if signature is None:
        return None
    for record in records:
        if record["kind"] == "p256" and v.p256_verify(record["x"], record["y"], message, signature):
            return record
    return None


def _name_of(record):
    meta = record.get("meta") or {}
    return " ".join([
        record["file"].stem, str(meta.get("role", "")), str(meta.get("keyId", "")), str(meta.get("name", "")),
    ]).lower()


def _by_name(records, *needles, kind=None):
    for record in records:
        if kind is not None and record["kind"] != kind:
            continue
        text = _name_of(record)
        if all(needle in text for needle in needles):
            return record
    return None


def discover_keys(pack, keys_dir):
    """Identify the pinned keys of a valid pack by verifying its signatures, with a
    filename/role fallback. Returns (keys, records)."""
    records = load_public_key_records(keys_dir)
    keys = {}
    receipt = pack.get("receipt") if isinstance(pack.get("receipt"), dict) else {}
    body = receipt.get("body") if isinstance(receipt.get("body"), dict) else {}

    def p256(record):
        return record if record is not None and record["kind"] == "p256" else None

    issuer = None
    try:
        digest = v.fingerprint(body)
        if isinstance(receipt.get("signature"), dict):
            issuer = _find_sig_key(records, (v.RECEIPT_SIGNATURE_PREFIX + digest).encode("utf-8"), receipt["signature"].get("value"))
    except Exception:
        issuer = None
    keys["issuer"] = p256(issuer) or p256(_by_name(records, "issuer", kind="p256"))

    approver = None
    approval = body.get("approval") if isinstance(body, dict) else None
    if isinstance(approval, dict) and isinstance(approval.get("payload"), dict) and isinstance(approval.get("signature"), dict):
        try:
            digest = v.fingerprint(approval["payload"])
            approver = _find_sig_key(records, (v.APPROVAL_SIGNATURE_PREFIX + digest).encode("utf-8"), approval["signature"].get("value"))
        except Exception:
            approver = None
    keys["approver"] = p256(approver) or p256(_by_name(records, "approver", kind="p256"))

    anchor = None
    guard = pack.get("guard") if isinstance(pack.get("guard"), dict) else {}
    if isinstance(guard.get("anchor"), dict):
        anchor = guard["anchor"]
    guard_key = None
    if isinstance(anchor, dict) and isinstance(anchor.get("signature"), dict):
        try:
            digest = v.fingerprint({k: val for k, val in anchor.items() if k != "signature"})
            guard_key = _find_sig_key(records, (v.GUARD_ANCHOR_SIGNATURE_PREFIX + digest).encode("utf-8"), anchor["signature"].get("value"))
        except Exception:
            guard_key = None
    keys["guard"] = p256(guard_key) or p256(_by_name(records, "guard", kind="p256"))

    witness_keys = {}
    for statement in pack.get("witnesses") or []:
        if not isinstance(statement, dict) or not isinstance(statement.get("witness"), dict):
            continue
        key_id = statement["witness"].get("keyId")
        if not isinstance(key_id, str) or not isinstance(statement.get("signature"), dict):
            continue
        found = None
        try:
            digest = v.fingerprint({k: val for k, val in statement.items() if k != "signature"})
            found = _find_sig_key(records, (v.EVIDENCE_WITNESS_SIGNATURE_PREFIX + digest).encode("utf-8"), statement["signature"].get("value"))
        except Exception:
            found = None
        if found is None:
            found = _by_name(records, key_id.lower(), kind="p256") or _by_name(records, "witness", key_id.split("-")[-1], kind="p256")
        if found is not None:
            witness_keys[key_id] = found
    keys["witnesses"] = witness_keys

    supply = pack.get("supply") if isinstance(pack.get("supply"), dict) else {}
    supply_key = None
    if isinstance(supply.get("signature"), dict) and v.is_sha256_hex(supply.get("attestationDigest")):
        signature = v.b64url_decode_strict(supply["signature"].get("value"))
        message = (v.SUPPLY_SIGNATURE_PREFIX + supply["attestationDigest"]).encode("utf-8")
        if signature is not None:
            for record in records:
                if record["kind"] == "ed25519" and v.ed25519_verify(record["pub"], message, signature):
                    supply_key = record
                    break
    keys["supply"] = supply_key or _by_name(records, "supply", kind="ed25519") or _by_name(records, kind="ed25519")

    tsa_key = None
    timestamp = pack.get("timestamp")
    if isinstance(timestamp, dict) and isinstance(timestamp.get("token"), str):
        raw = v.b64_standard_decode_strict(timestamp["token"])
        if raw is not None:
            try:
                info = v.parse_timestamp_token(raw)
                for record in records:
                    if record["kind"] in ("p256", "rsa") and v._verify_timestamp_token_signature(info, record)[0]:
                        tsa_key = record
                        break
            except v.TimestampProblem:
                pass
    keys["tsa"] = tsa_key or _by_name(records, "tsa", kind="p256") or _by_name(records, "tsa", kind="rsa")
    return keys, records


def derive_now_ms(pack, fallback="2026-12-17T10:01:00.000Z"):
    """A valid evaluation time for a valid pack: after every issuedAt/genTime, before approval expiry."""
    lower = 0
    guard = pack.get("guard") if isinstance(pack.get("guard"), dict) else {}
    anchor = guard.get("anchor") if isinstance(guard.get("anchor"), dict) else {}
    values = [anchor.get("issuedAt")]
    for statement in pack.get("witnesses") or []:
        if isinstance(statement, dict):
            values.append(statement.get("issuedAt"))
    receipt = pack.get("receipt") if isinstance(pack.get("receipt"), dict) else {}
    body = receipt.get("body") if isinstance(receipt.get("body"), dict) else {}
    values.append(body.get("issuedAt"))
    for value in values:
        ms = v.canonical_timestamp_to_ms(value) if isinstance(value, str) else None
        if ms is not None:
            lower = max(lower, ms)
    timestamp = pack.get("timestamp")
    if isinstance(timestamp, dict) and isinstance(timestamp.get("token"), str):
        raw = v.b64_standard_decode_strict(timestamp["token"])
        if raw is not None:
            try:
                lower = max(lower, v.parse_timestamp_token(raw)["genTimeMs"])
            except v.TimestampProblem:
                pass
    upper = None
    approval = body.get("approval") if isinstance(body, dict) else None
    if isinstance(approval, dict) and isinstance(approval.get("payload"), dict):
        expires = v.canonical_timestamp_to_ms(approval["payload"].get("expiresAt"))
        if expires is not None:
            upper = expires
    if upper is not None and lower + 1000 >= upper:
        if lower < upper:
            return lower
        return v.parse_now_input(fallback)
    return lower + 1000


def build_v2_options(keys, now_ms, *, expected_params_present=False, expected_params=None, **overrides):
    options = {
        "issuer_key": keys["issuer"],
        "approver_key": keys.get("approver"),
        "supply_key": keys.get("supply"),
        "guard_key": keys.get("guard"),
        "witness_keys": keys.get("witnesses"),
        "witness_threshold": 2,
        "tsa_key": keys.get("tsa"),
        "now_ms": now_ms,
        "require_approval": True,
        "require_supply_verdict": "pass",
    }
    if expected_params_present:
        options["expected_params"] = expected_params
    options.update(overrides)
    return options


def codes_of(result):
    return [item["code"] for item in result.get("errors", [])]


def messages_of(result):
    return [item["message"] for item in result.get("errors", [])]


def has_message(result, needle):
    return any(needle in item["message"] for item in result.get("errors", []))


def flip_b64url_char(value, index=None):
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    chars = list(value)
    if index is None:
        index = len(chars) // 2
    position = alphabet.index(chars[index])
    chars[index] = alphabet[(position + 1) % len(alphabet)]
    return "".join(chars)


# ======================================================================================
# Test-only signing helpers (deterministic, NOT production cryptography). They exist so
# tamper tests can produce *validly re-signed* artefacts with fixture private keys.
# ======================================================================================
def load_private_materials(keys_dir):
    """Private test keys committed/generated by the fixture, keyed for lookup by public key."""
    materials = []
    for path in sorted(Path(keys_dir).iterdir()):
        if not path.is_file() or path.suffix not in (".json", ".key"):
            continue
        try:
            obj = _read_json(path)
        except (OSError, ValueError):
            continue
        if not isinstance(obj, dict):
            continue
        if isinstance(obj.get("privateKeyJwk"), dict) and obj["privateKeyJwk"].get("kty") == "EC":
            jwk = obj["privateKeyJwk"]
            materials.append({
                "kind": "p256", "d": jwk.get("d"), "jwk": jwk,
                "public_x": jwk.get("x"), "public_y": jwk.get("y"), "file": path,
            })
        elif isinstance(obj.get("private_key"), str) and isinstance(obj.get("public_key"), str):
            materials.append({
                "kind": "ed25519", "seed": v.b64url_decode_strict(obj["private_key"]),
                "public_x": obj["public_key"], "keyId": obj.get("key_id"), "file": path,
            })
    return materials


def private_for(materials, record):
    if record is None:
        return None
    for material in materials:
        if material["kind"] != record["kind"]:
            continue
        if record["kind"] == "p256" and material["public_x"] == record["jwk"]["x"] and material["public_y"] == record["jwk"]["y"]:
            return material
        if record["kind"] == "ed25519" and material["public_x"] == record["jwk"]["x"] and material.get("seed"):
            return material
    return None


def p256_sign_raw(material, message):
    """Deterministic test-only ECDSA P-256 SHA-256 signature (r||s)."""
    d = int.from_bytes(v.b64url_decode_strict(material["d"]), "big")
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    counter = 0
    while True:
        seed = b"python-verifier-test-nonce" + bytes([counter & 0xFF]) + d.to_bytes(32, "big") + message
        k = int.from_bytes(hashlib.sha256(seed).digest(), "big") % (v.P256_N - 1) + 1
        point = v._p256_scalar_mult(k, (v.P256_GX, v.P256_GY))
        zinv = pow(point[2], v.P256_P - 2, v.P256_P)
        r = (point[0] * zinv * zinv) % v.P256_P % v.P256_N
        if r == 0:
            counter += 1
            continue
        s = (pow(k, v.P256_N - 2, v.P256_N) * (z + r * d)) % v.P256_N
        if s == 0:
            counter += 1
            continue
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _ed_encode_point(point):
    x, y, z, _ = point
    zinv = pow(z, v.ED_P - 2, v.ED_P)
    x = (x * zinv) % v.ED_P
    y = (y * zinv) % v.ED_P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed25519_public_from_seed(seed):
    digest = hashlib.sha512(seed).digest()
    scalar_bytes = bytearray(digest[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 127
    scalar_bytes[31] |= 64
    return _ed_encode_point(v._ed_scalar_mult(v._ed_base_point(), int.from_bytes(scalar_bytes, "little")))


def ed25519_sign_seed(seed, message):
    """RFC 8032 Ed25519 signing (test-only, mirrors agent-supply's reference implementation)."""
    digest = hashlib.sha512(seed).digest()
    scalar_bytes = bytearray(digest[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 127
    scalar_bytes[31] |= 64
    scalar = int.from_bytes(scalar_bytes, "little")
    public_key = _ed_encode_point(v._ed_scalar_mult(v._ed_base_point(), scalar))
    nonce = int.from_bytes(hashlib.sha512(digest[32:] + message).digest(), "little") % v.ED_L
    encoded_nonce = _ed_encode_point(v._ed_scalar_mult(v._ed_base_point(), nonce))
    challenge = int.from_bytes(hashlib.sha512(encoded_nonce + public_key + message).digest(), "little") % v.ED_L
    response = (nonce + challenge * scalar) % v.ED_L
    return encoded_nonce + response.to_bytes(32, "little")


def es256_sign(material, message):
    return v.b64url_encode(p256_sign_raw(material, message))


def resign_statement(statement, material):
    digest = v.fingerprint({k: val for k, val in statement.items() if k != "signature"})
    statement["signature"] = {"alg": "ES256", "value": es256_sign(material, (v.EVIDENCE_WITNESS_SIGNATURE_PREFIX + digest).encode("utf-8"))}


def resign_anchor(anchor, material):
    digest = v.fingerprint({k: val for k, val in anchor.items() if k != "signature"})
    anchor["signature"] = {"alg": "ES256", "value": es256_sign(material, (v.GUARD_ANCHOR_SIGNATURE_PREFIX + digest).encode("utf-8"))}


def resign_receipt(receipt, material):
    digest = v.fingerprint(receipt["body"])
    receipt["signature"] = {"alg": "ES256", "value": es256_sign(material, (v.RECEIPT_SIGNATURE_PREFIX + digest).encode("utf-8"))}


def resign_approval(approval, material):
    digest = v.fingerprint(approval["payload"])
    approval["signature"] = {"alg": "ES256", "value": es256_sign(material, (v.APPROVAL_SIGNATURE_PREFIX + digest).encode("utf-8"))}


def resign_supply(pack, material):
    digest = pack["supply"]["attestationDigest"]
    signature = ed25519_sign_seed(material["seed"], (v.SUPPLY_SIGNATURE_PREFIX + digest).encode("utf-8"))
    pack["supply"]["signature"]["value"] = v.b64url_encode(signature)


def rehash_guard_chain(pack):
    prev = v.GUARD_GENESIS_HASH
    for index, event in enumerate(pack["guard"]["audit"]):
        event["prevHash"] = prev
        event["seq"] = index + 1
        event["hash"] = v.guard_event_hash(event)
        prev = event["hash"]
    pack["guard"]["root"] = prev
    return prev


# ======================================================================================
# Pure crypto + canonical JSON (no fixture needed)
# ======================================================================================
class TestCryptoAndCanonical(unittest.TestCase):
    def test_evidence_identity_vector_a(self):
        params = {"to": "alice@example.com", "subject": "hello"}
        self.assertEqual(
            v.params_fingerprint(params),
            "245994f028e1c68dd5102a28099721227e01326cedbb20d10686fb610c3ceb83",
        )
        body = (
            '{"attestationVersion":1,"kind":"agent-supply.skill-audit","issuedAt":"2026-12-17T00:00:00.000Z",'
            '"skill":{"files":[],"name":"demo-skill","version":"0.1.0"},"verdict":"pass",'
            '"summary":{"errors":0,"info":0,"warnings":0},"findings":[]}'
        )
        supply_digest = v.sha256_hex_text(v.canonical_json(json.loads(body)))
        self.assertEqual(supply_digest, "e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95")
        preimage = v.canonical_json({
            "action": "email.send",
            "paramsFingerprint": "245994f028e1c68dd5102a28099721227e01326cedbb20d10686fb610c3ceb83",
            "supplyDigest": "e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95",
        })
        self.assertEqual(
            preimage,
            '{"action":"email.send","paramsFingerprint":"245994f028e1c68dd5102a28099721227e01326cedbb20d10686fb610c3ceb83",'
            '"supplyDigest":"e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95"}',
        )
        self.assertEqual(
            v.compute_evidence_id(
                "email.send",
                "245994f028e1c68dd5102a28099721227e01326cedbb20d10686fb610c3ceb83",
                "e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95",
            ),
            "60cf4258bd00e11c0cc790117b6f89eb9cd0410703ac509f0dca2428aa4177b9",
        )

    def test_canonical_json_basics(self):
        self.assertEqual(v.canonical_json({"b": 1, "a": [1, 2.5, True, None, "x\ny\u00e9\b\"\\"]}),
                         '{"a":[1,2.5,true,null,"x\\ny\u00e9\\b\\"\\\\"],"b":1}')
        self.assertEqual(v.canonical_json({"z": {"q": -0.0, "p": 1e21, "r": 1e-7, "s": 123.456, "t": 1.0, "v": 1e20}}),
                         '{"z":{"p":1e+21,"q":0,"r":1e-7,"s":123.456,"t":1,"v":100000000000000000000}}')
        self.assertEqual(v.canonical_json({"Z": 3, "e": 2, "\u00e9": 1}), '{"Z":3,"e":2,"\u00e9":1}')
        with self.assertRaises(v.CanonicalJsonError):
            v.canonical_json({"x": float("nan")})
        with self.assertRaises(v.CanonicalJsonError):
            v.canonical_json({"x": 2 ** 60})
        with self.assertRaises(v.CanonicalJsonError):
            v.canonical_json({"\ud800": 1})
        with self.assertRaises(v.CanonicalJsonError):
            v.canonical_json({"x": object()})

    def test_parse_json_rejects_duplicates_and_constants(self):
        self.assertEqual(v.parse_json_text('{"a":1,"b":[true,null]}'), {"a": 1, "b": [True, None]})
        for bad in ('{"a":1,"a":2}', '{"a":NaN}', '{"a":Infinity}', "{not json"):
            with self.assertRaises(v.JsonInputError):
                v.parse_json_text(bad)

    def test_sha256_hex_and_timestamps(self):
        self.assertEqual(v.sha256_hex_text("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertTrue(v.is_canonical_timestamp("2026-12-17T00:00:00.000Z"))
        for bad in ("2026-12-17T00:00:00Z", "2026-12-17T00:00:00.000+08:00", "2026-12-17", "2026-02-30T00:00:00.000Z", 123):
            self.assertFalse(v.is_canonical_timestamp(bad))
        self.assertEqual(v.parse_now_input("2026-12-17T00:01:00.000Z"), 1797465660000)
        self.assertEqual(v.parse_now_input("2026-12-17T08:01:00+08:00"), 1797465660000)
        self.assertEqual(v.parse_now_input("2026-12-17T00:01:00Z"), 1797465660000)
        self.assertEqual(v._ms_to_canonical(1797465660000), "2026-12-17T00:01:00.000Z")

    def test_rfc8032_ed25519_vectors(self):
        vectors = [
            ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
             "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
            ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
             "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
            ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
             "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
        ]
        for public_hex, message_hex, signature_hex in vectors:
            public_key = bytes.fromhex(public_hex)
            message = bytes.fromhex(message_hex)
            signature = bytes.fromhex(signature_hex)
            self.assertTrue(v.ed25519_verify(public_key, message, signature))
            self.assertFalse(v.ed25519_verify(public_key, message + b"x", signature))
            bad = bytearray(signature)
            bad[0] ^= 0x01
            self.assertFalse(v.ed25519_verify(public_key, message, bytes(bad)))
            self.assertFalse(v.ed25519_verify(public_key, message, signature[:63]))

    def test_supply_signing_vector_b(self):
        public_key = v.b64url_decode_strict("A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg")
        message = b"agent-supply-v1:attestation:e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95"
        signature = v.b64url_decode_strict(
            "BJjebqZOjKWUAKCIFIhgtS9ze3z_9IJSA-ronjwe1OwenLLGIlpmeyZkAmfLHtRfoBzBfx_PBdsNeWQv26PKBg"
        )
        self.assertTrue(v.ed25519_verify(public_key, message, signature))
        self.assertFalse(v.ed25519_verify(public_key, message + b"0", signature))
        # The fixed test seed from contract vector B signs to the same signature.
        seed = v.b64url_decode_strict("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
        self.assertEqual(v.b64url_encode(ed25519_sign_seed(seed, message)),
                         "BJjebqZOjKWUAKCIFIhgtS9ze3z_9IJSA-ronjwe1OwenLLGIlpmeyZkAmfLHtRfoBzBfx_PBdsNeWQv26PKBg")

    def test_cross_language_vectors_generated_with_node(self):
        # Generated with Node 24 WebCrypto / crypto.sign for an independent cross-check.
        message = b"omni-python-verifier cross-language check"
        ed_x = v.b64url_decode_strict("df3aFk60ZYR6U2_qHIrHHVv31grvc_R-7SD6oXdih7g")
        ed_sig = v.b64url_decode_strict("Se3evDx2J0V0f_sP1xVGbbMCZ1WaO9oq97O6fT2aPmnnbJs7Bzor4i1SEnRWvSVzRXeGlYTJ6ejsl_Y95xczBg")
        self.assertTrue(v.ed25519_verify(ed_x, message, ed_sig))
        self.assertFalse(v.ed25519_verify(ed_x, b"other", ed_sig))

        x = int.from_bytes(v.b64url_decode_strict("E-Vlpv2tnK6lLYacmDt5z12myv7d5rvG6Bo2xtlruHw"), "big")
        y = int.from_bytes(v.b64url_decode_strict("Vo0IBe6dJf2BwHmSbCEypEqTlC7OxgB7biaDKy41cb4"), "big")
        sig = v.b64url_decode_strict("vQE64YgXz1fixEBekqHElgZgSg2aQrboBEocKA-aWOC2E_pkPOKD0SY6fAobNKk9yGASwo3wLOFn47EdVKbOuQ")
        self.assertTrue(v.p256_verify(x, y, message, sig))
        self.assertFalse(v.p256_verify(x, y, b"other", sig))
        bad = bytearray(sig)
        bad[40] ^= 0x01
        self.assertFalse(v.p256_verify(x, y, message, bytes(bad)))
        self.assertFalse(v.p256_verify(x, y + 1, message, sig))  # off-curve public key

        n = int.from_bytes(v.b64url_decode_strict(
            "mU9_WilMSi8pC7U7Kb5b4MMXspRunUs32jwUMbC3JCbbWiDDTaxRLUdVWsgC-BGiXV6t2z6UA0zDfUDxHgFBJl9Iv0siGGIypImQ9MlmTCnfXUdxWwYGFBp3UZzb2yUWDuzS6OIhf24LNVLS9OSqAh982FeGedHhrrDVP-ImCE6BiDst6vkliYafNnHJSu1F6oaRowcLxLu3cpK2WFF2mnZjQ-X1skvNuxz2ul873FBVWGYxSA1ut1Slt6oVKNp_aAHRqnZ_Fx6IszjWRVAyvLkzCEcC2Pf0EScNZb-NfZyNO7SttLkVj4rtievN9L4DlO1dVG8IHIN9cDc6qzSAjw"), "big")
        e = int.from_bytes(v.b64url_decode_strict("AQAB"), "big")
        sig_rsa = base64.b64decode(
            "Eg2apbsN17IgMzXbR9dTWxFfNdbjELADxnOnwgsG5/PTn9WTFnYdtP3chWioilR6u+c8dU/bGbwR/ZL0rRsdMLcLvJPIyZQeKewX12FeeEIzvzWLgBZ/mkmIlMrB3E1VMt+bhS/zFNbhz2p2goEbHYfyj/LbKBQiNljfDmOi+EkxWJoHzTEzDI/xkXVYt74/AIp9OWSzJggZ8XJTAiZ5vvbQgRvjnYkCpykXN692fdte+/604RBV51hE29fSiwRAzV7rP5pKTxJblNF8eiAJehNPjiuf3IlrferBD4CXse1+2KnZ5aq/BXHrYGa5Feq9pyDb+DnxKrL1j7uTS587+A==")
        self.assertTrue(v.rsa_pkcs1_v15_sha256_verify(n, e, message, sig_rsa))
        self.assertFalse(v.rsa_pkcs1_v15_sha256_verify(n, e, b"other", sig_rsa))

    def test_der_ecdsa_signature_padding(self):
        # r/s with the top bit set carry a DER sign-padding 0x00. Both must be handled.
        r = int("ab31f666" + "11" * 28, 16)
        s = int("ad7a07d4" + "22" * 28, 16)
        r_der = r.to_bytes(32, "big")
        s_der = s.to_bytes(32, "big")
        # DER INTEGERs are signed: a positive value with the top bit set needs a 0x00 sign pad.
        if r_der[0] & 0x80:
            r_der = b"\x00" + r_der
        if s_der[0] & 0x80:
            s_der = b"\x00" + s_der
        self.assertEqual((len(r_der), len(s_der)), (33, 33))
        body = b"\x02" + bytes([len(r_der)]) + r_der + b"\x02" + bytes([len(s_der)]) + s_der
        der = b"\x30" + bytes([len(body)]) + body
        raw = v._der_ecdsa_signature_to_raw(der)
        self.assertIsNotNone(raw)
        self.assertEqual(len(raw), 64)
        self.assertEqual(raw, r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        # Non-minimal INTEGER (00 7f ...) is rejected.
        non_minimal = b"\x02\x02\x00\x7f\x02\x01\x01"
        der_bad = b"\x30" + bytes([len(non_minimal)]) + non_minimal
        self.assertIsNone(v._der_ecdsa_signature_to_raw(der_bad))
        # Trailing bytes / zero values are rejected.
        self.assertIsNone(v._der_ecdsa_signature_to_raw(der + b"\x00"))
        zero = b"\x30\x06\x02\x01\x00\x02\x01\x01"
        self.assertIsNone(v._der_ecdsa_signature_to_raw(zero))

    def test_der_reader_rejects_malformed(self):
        for bad in (b"", b"\x30", b"\x30\x80", b"\x30\x81\x05" + b"\x00" * 5, b"\x30\x05\x00\x00",
                    b"\x30\x05\x00\x00\x00\x00", b"\x30\x82\x00\x80" + b"\x00" * 128, b"\x30\x02\x04", b"\x00\x00", b"\x1f\x01\x00"):
            with self.assertRaises(v.DerError):
                v.der_read(bad, 0, len(bad))


# ======================================================================================
# v1 fixture (committed omni-receipt/vectors/evidence-v1)
# ======================================================================================
@unittest.skipUnless(find_receipt_dir() is not None, "omni-receipt/vectors/evidence-v1 not found")
class TestV1Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.receipt_dir = find_receipt_dir()
        cls.vector_dir = cls.receipt_dir / "vectors" / "evidence-v1"
        cls.keys_dir = cls.vector_dir / "keys"
        cls.issuer = v.load_key_file(cls.keys_dir / "test-evidence-issuer-key.public.json")
        cls.approver = v.load_key_file(cls.keys_dir / "test-evidence-approver-key.public.json")
        cls.other = v.load_key_file(cls.keys_dir / "test-evidence-other-key.public.json")
        cls.approval_pack = _read_json(cls.vector_dir / "evidence-pack.json")
        cls.auto_pack = _read_json(cls.vector_dir / "evidence-pack-auto.json")

    def options(self, **overrides):
        options = {
            "issuer_key": self.issuer,
            "approver_key": self.approver,
            "now_ms": v.parse_now_input(NOW_V1),
            "require_approval": True,
        }
        options.update(overrides)
        return options

    def verify(self, pack, **overrides):
        return v.verify_evidence_pack(pack, self.options(**overrides))

    def test_approval_pack_verifies(self):
        result = self.verify(self.approval_pack)
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(result["evidenceVersion"], 1)
        self.assertEqual(result["errors"], [])
        self.assertEqual(set(result["checks"]), {"supply", "evidenceId", "guardAudit", "guardRoot", "guardEvent", "receipt", "receiptAnchor"})
        self.assertTrue(all(result["checks"].values()))
        self.assertEqual(result["evidenceId"], "9a5d9d8db31b034fcf90742180d284dbbb8ee1f41b784741471c9007e38cbf90")
        self.assertEqual(result["assurance"], {
            "selfConsistent": True, "supplySigned": False, "guardAnchored": False, "witnessed": False, "timestamped": False,
        })
        self.assertEqual(result["verifier"], "python-stdlib")

    def test_auto_pack_verifies_without_approval(self):
        result = v.verify_evidence_pack(self.auto_pack, {
            "issuer_key": self.issuer, "now_ms": v.parse_now_input(NOW_V1),
        })
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(result["evidenceId"], "98784ac6c0393ec5977467b7c3b3cceed3acdbf5c64daf652b1f7a614ad5dc2e")
        # requireApproval fails closed.
        result = v.verify_evidence_pack(self.auto_pack, {
            "issuer_key": self.issuer, "now_ms": v.parse_now_input(NOW_V1), "require_approval": True,
        })
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["receipt-invalid"])
        self.assertIn("[approval-missing]", messages_of(result)[0])
        self.assertFalse(result["checks"]["receipt"])
        self.assertTrue(result["checks"]["guardEvent"])

    def test_expected_params(self):
        params = {"to": "alice@example.com", "subject": "hello"}
        result = self.verify(self.approval_pack, expected_params=params)
        self.assertTrue(result["ok"], result["errors"])
        result = self.verify(self.approval_pack, expected_params={"to": "mallory@example.com", "subject": "hello"})
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["receipt-invalid"])
        self.assertIn("[params-mismatch]", messages_of(result)[0])

    def test_wrong_issuer_key(self):
        result = self.verify(self.approval_pack, issuer_key=self.other)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["receipt-invalid"])
        self.assertIn("[signature-invalid]", messages_of(result)[0])
        self.assertEqual([c for c, ok in result["checks"].items() if not ok], ["receipt"])

    def test_wrong_approver_key(self):
        result = self.verify(self.approval_pack, approver_key=self.other)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["receipt-invalid"])
        self.assertIn("[approval-signature-invalid]", messages_of(result)[0])
        self.assertFalse(result["checks"]["receipt"])

    def test_approval_expired_at_now(self):
        result = self.verify(self.approval_pack, now_ms=v.parse_now_input("2026-12-17T00:06:00.000Z"))
        self.assertFalse(result["ok"])
        self.assertIn("[approval-expired]", messages_of(result)[0])
        self.assertEqual([c for c, ok in result["checks"].items() if not ok], ["receipt"])

    def test_supply_body_tamper(self):
        pack = copy.deepcopy(self.approval_pack)
        pack["supply"]["findings"][0]["message"] = "tampered"
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["supply-digest-mismatch"])
        self.assertFalse(result["checks"]["supply"])
        self.assertEqual([c for c, ok in result["checks"].items() if not ok], ["supply"])

    def test_supply_verdict_and_digest_tamper(self):
        pack = copy.deepcopy(self.approval_pack)
        pack["supply"]["verdict"] = "fail"
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertIn("supply-digest-mismatch", codes_of(result))
        self.assertIn("supply-verdict", codes_of(result))
        pack = copy.deepcopy(self.approval_pack)
        pack["supply"]["attestationDigest"] = "0" * 64
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertIn("supply-digest-mismatch", codes_of(result))
        self.assertIn("evidence-id-mismatch", codes_of(result))
        self.assertTrue(result["checks"]["guardEvent"])  # guardEvent matches pack.evidenceId, which was not changed

    def test_evidence_id_tamper(self):
        pack = copy.deepcopy(self.approval_pack)
        pack["evidenceId"] = "1" * 64
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertIn("evidence-id-mismatch", codes_of(result))
        self.assertIn("guard-event-missing", codes_of(result))
        self.assertFalse(result["checks"]["evidenceId"])
        self.assertNotIn("evidenceId", result)

    def test_guard_event_field_tamper(self):
        pack = copy.deepcopy(self.approval_pack)
        pack["guard"]["audit"][1]["resource"] = "tampered@example.com"
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["guard-chain-invalid"])
        self.assertIn("[hash-mismatch]", messages_of(result)[0])
        self.assertFalse(result["checks"]["guardAudit"])
        self.assertTrue(result["checks"]["guardRoot"])

    def test_guard_seq_and_prevhash_tamper(self):
        pack = copy.deepcopy(self.approval_pack)
        pack["guard"]["audit"][1]["seq"] = 5
        result = self.verify(pack)
        self.assertIn("[sequence-gap]", messages_of(result)[0])
        pack = copy.deepcopy(self.approval_pack)
        pack["guard"]["audit"][1]["prevHash"] = "f" * 64
        result = self.verify(pack)
        self.assertIn("[prev-mismatch]", messages_of(result)[0])

    def test_guard_root_tamper(self):
        pack = copy.deepcopy(self.approval_pack)
        pack["guard"]["root"] = "2" * 64
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertIn("guard-root-mismatch", codes_of(result))
        self.assertIn("receipt-anchor-mismatch", codes_of(result))
        self.assertFalse(result["checks"]["guardRoot"])
        self.assertFalse(result["checks"]["receiptAnchor"])

    def test_guard_root_consistency_empty_chain(self):
        # An empty audit chain has the genesis root but cannot contain the executed event.
        pack = copy.deepcopy(self.approval_pack)
        pack["guard"]["audit"] = []
        pack["guard"]["root"] = v.GUARD_GENESIS_HASH
        result = self.verify(pack)
        self.assertIn("guard-event-missing", codes_of(result))
        self.assertTrue(result["checks"]["guardAudit"])
        self.assertTrue(result["checks"]["guardRoot"])
        self.assertFalse(result["checks"]["guardEvent"])
        self.assertIn("receipt-anchor-mismatch", codes_of(result))

    def test_receipt_tamper(self):
        pack = copy.deepcopy(self.approval_pack)
        pack["receipt"]["body"]["action"]["resource"] = "mallory@example.com"
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertIn("receipt-invalid", codes_of(result))
        self.assertIn("[signature-invalid]", " ".join(messages_of(result)))

    def test_receipt_audit_anchor_tamper(self):
        pack = copy.deepcopy(self.approval_pack)
        pack["receipt"]["body"]["auditAnchor"] = "3" * 64
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertIn("receipt-anchor-mismatch", codes_of(result))
        self.assertFalse(result["checks"]["receiptAnchor"])

    def test_approval_link_tamper(self):
        # Editing the executed event's approvalId breaks the event hash AND the link.
        pack = copy.deepcopy(self.approval_pack)
        executed = pack["guard"]["audit"][-1]
        executed["approvalId"] = "different-approval-id"
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertIn("approval-link-mismatch", codes_of(result))
        self.assertIn("guard-chain-invalid", codes_of(result))
        self.assertFalse(result["checks"]["guardEvent"])
        # Removing the approvalId from an approval-bearing receipt is also a link mismatch.
        pack = copy.deepcopy(self.approval_pack)
        pack["guard"]["audit"][-1].pop("approvalId")
        result = self.verify(pack)
        self.assertIn("approval-link-mismatch", codes_of(result))

    def test_unknown_top_level_member(self):
        pack = copy.deepcopy(self.approval_pack)
        pack["extra"] = 1
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["invalid-pack"])
        self.assertFalse(any(result["checks"].values()))

    def test_missing_version_and_wrong_version(self):
        pack = copy.deepcopy(self.approval_pack)
        pack.pop("evidenceVersion")
        self.assertEqual(codes_of(self.verify(pack)), ["invalid-pack"])
        pack = copy.deepcopy(self.approval_pack)
        pack["evidenceVersion"] = 3
        self.assertEqual(codes_of(self.verify(pack)), ["unsupported-version"])

    def test_malformed_inputs_never_raise(self):
        for pack in (None, [], "x", 5, {}, {"evidenceVersion": 1}, {"evidenceVersion": 1, "supply": [], "guard": None, "receipt": [], "evidenceId": 7}):
            result = self.verify(pack)
            self.assertIsInstance(result, dict)
            self.assertFalse(result["ok"])
        result = v.verify_evidence_pack(self.approval_pack, {"issuer_key": None, "now_ms": v.parse_now_input(NOW_V1)})
        self.assertFalse(result["ok"])
        self.assertIn("issuer-key-missing", codes_of(result))

    def test_supply_verdict_any_option(self):
        pack = copy.deepcopy(self.auto_pack)
        # Rebuild a consistent "fail" attestation body/digest in-test (no re-signing needed for v1).
        pack["supply"]["verdict"] = "fail"
        pack["supply"]["attestationDigest"] = v.fingerprint({k: val for k, val in pack["supply"].items() if k != "attestationDigest"})
        pack["evidenceId"] = v.compute_evidence_id(
            "file.read", pack["receipt"]["body"]["action"]["paramsFingerprint"], pack["supply"]["attestationDigest"])
        # Without re-signing the receipt/guard the pack fails for other reasons, so test the supply step directly.
        issues = v.Issues()
        ok_default, _ = v.verify_supply(pack["supply"], "pass", 1, issues)
        self.assertFalse(ok_default)
        self.assertIn("supply-verdict", issues.codes())
        ok_any, digest = v.verify_supply(pack["supply"], "any", 1, v.Issues())
        self.assertTrue(ok_any)
        self.assertEqual(digest, pack["supply"]["attestationDigest"])

    def test_cli_json_exit_codes_and_determinism(self):
        pack = self.vector_dir / "evidence-pack.json"
        args = [sys.executable, str(SCRIPT), str(pack),
                "--issuer-key", str(self.keys_dir / "test-evidence-issuer-key.public.json"),
                "--approver-key", str(self.keys_dir / "test-evidence-approver-key.public.json"),
                "--now", NOW_V1, "--require-approval", "--json"]
        first = subprocess.run(args, capture_output=True, text=True, encoding="utf-8")
        second = subprocess.run(args, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(len(first.stdout.strip().splitlines()), 1)
        result = json.loads(first.stdout)
        self.assertTrue(result["ok"])
        self.assertEqual(result["verifier"], "python-stdlib")
        self.assertEqual(result["evidenceVersion"], 1)
        self.assertIn("checks", result)
        self.assertIn("errors", result)
        self.assertEqual(first.stderr, "")

        bad = subprocess.run(args[:-2] + ["--issuer-key", str(self.keys_dir / "test-evidence-other-key.public.json"), "--json"],
                             capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(bad.returncode, 1)
        bad_result = json.loads(bad.stdout)
        self.assertFalse(bad_result["ok"])
        self.assertIn("receipt-invalid", [e["code"] for e in bad_result["errors"]])

        human = subprocess.run(args[:-1], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(human.returncode, 0, human.stderr)
        self.assertIn("ok: true", human.stdout)
        self.assertIn("verifier: python-stdlib", human.stdout)
        self.assertIn("supply", human.stdout)

        mismatch = subprocess.run(args[:-2] + ["--expect-version", "2", "--json"], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(mismatch.returncode, 1)
        mismatch_result = json.loads(mismatch.stdout)
        self.assertFalse(mismatch_result["ok"])
        self.assertIn("unsupported-version", [e["code"] for e in mismatch_result["errors"]])

    def test_cli_usage_errors_exit_2(self):
        pack = str(self.vector_dir / "evidence-pack.json")
        issuer = str(self.keys_dir / "test-evidence-issuer-key.public.json")
        base = [sys.executable, str(SCRIPT)]
        cases = [
            base + [pack, "--issuer-key", issuer, "--bogus-flag"],  # unknown flag
            base + [pack],  # missing required --issuer-key
            base + [str(self.vector_dir / "does-not-exist.json"), "--issuer-key", issuer],  # missing pack
            base + [pack, "--issuer-key", str(self.vector_dir / "missing-key.json")],  # missing key file
            base + [pack, "--issuer-key", issuer, "--witness-key", "no-equals-sign"],  # bad --witness-key
            base + [pack, "--issuer-key", issuer, "--now", "not-a-time"],  # bad --now
            base + [pack, "--issuer-key", issuer, "--expected-params", str(self.vector_dir / "missing.json")],
        ]
        for args in cases:
            result = subprocess.run(args, capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(result.returncode, 2, "expected exit 2 for %r: %s" % (args[2:], result.stderr))
            self.assertEqual(result.stdout, "")
            self.assertNotEqual(result.stderr.strip(), "")

    def test_cli_malformed_json_inputs_exit_2(self):
        issuer = str(self.keys_dir / "test-evidence-issuer-key.public.json")
        with tempfile.TemporaryDirectory() as temp:
            bad_pack = Path(temp) / "bad-pack.json"
            bad_pack.write_text('{"evidenceVersion": 1, "evidenceVersion": 1}', encoding="utf-8")
            result = subprocess.run([sys.executable, str(SCRIPT), str(bad_pack), "--issuer-key", issuer],
                                    capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(result.returncode, 2)
            bad_key = Path(temp) / "bad-key.json"
            bad_key.write_text("{not json", encoding="utf-8")
            result = subprocess.run([sys.executable, str(SCRIPT), str(self.vector_dir / "evidence-pack.json"), "--issuer-key", str(bad_key)],
                                    capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(result.returncode, 2)
            private_key = Path(temp) / "private.json"
            private_key.write_text(json.dumps(_read_json(self.keys_dir / "test-evidence-issuer-key.private.json")), encoding="utf-8")
            result = subprocess.run([sys.executable, str(SCRIPT), str(self.vector_dir / "evidence-pack.json"), "--issuer-key", str(private_key)],
                                    capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(result.returncode, 2)  # private key file is a usage error, never used as a pin
            self.assertIn("private key material", result.stderr)


# ======================================================================================
# v2 fixture (omni-receipt/vectors/evidence-v2 or demo out/)
# ======================================================================================
@unittest.skipUnless(find_v2_fixture()[0] is not None, "no evidence-v2 fixture found (omni-receipt/vectors/evidence-v2 or omni-evidence-demo/out)")
class TestV2Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture_dir, cls.pack_path = find_v2_fixture()
        cls.keys_dir = cls.fixture_dir / "keys"
        cls.valid_pack = _read_json(cls.pack_path)
        if cls.valid_pack.get("evidenceVersion") != 2:
            raise unittest.SkipTest("discovered fixture pack is not an evidenceVersion 2 pack")
        cls.keys, cls.records = discover_keys(cls.valid_pack, cls.keys_dir)
        missing = [name for name in ("issuer", "approver", "guard", "supply") if cls.keys.get(name) is None]
        if missing or not cls.keys.get("witnesses"):
            raise unittest.SkipTest("could not identify all pinned keys in fixture (missing: %s)" % missing)
        cls.materials = load_private_materials(cls.keys_dir)
        cls.now_ms = derive_now_ms(cls.valid_pack)
        cls.now_iso = v._ms_to_canonical(cls.now_ms)
        cls.expected_params_path = cls.fixture_dir / "expected-params.json"
        cls.expected_params_present = False
        cls.expected_params = None
        if cls.expected_params_path.is_file():
            candidate = _read_json(cls.expected_params_path)
            try:
                fingerprint = v.params_fingerprint(candidate)
            except v.CanonicalJsonError:
                fingerprint = None
            if fingerprint == cls.valid_pack["receipt"]["body"]["action"]["paramsFingerprint"]:
                cls.expected_params_present = True
                cls.expected_params = candidate

    def pack(self):
        return copy.deepcopy(self.valid_pack)

    def options(self, **overrides):
        return build_v2_options(
            self.keys, self.now_ms,
            expected_params_present=self.expected_params_present, expected_params=self.expected_params,
            **overrides,
        )

    def verify(self, pack, **overrides):
        return v.verify_evidence_pack(pack, self.options(**overrides))

    def assert_only_check_failed(self, result, failed_checks):
        failing = {name for name, ok in result["checks"].items() if not ok and name != "timestampPresent"}
        self.assertEqual(failing, set(failed_checks), "checks failing: %s; errors: %s" % (failing, result["errors"]))

    def private(self, role):
        material = private_for(self.materials, self.keys.get(role))
        if material is None:
            self.skipTest("fixture does not commit a private test key for role %r, skipping re-sign tamper case" % role)
        return material

    def private_for_witness(self, key_id):
        material = private_for(self.materials, self.keys["witnesses"].get(key_id))
        if material is None:
            self.skipTest("fixture does not commit a private test key for witness %r, skipping re-sign tamper case" % key_id)
        return material

    # ---------- valid pack ----------
    def test_valid_pack_verifies(self):
        result = self.verify(self.valid_pack)
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(result["evidenceVersion"], 2)
        self.assertEqual(result["errors"], [])
        expected_checks = {
            "structure", "supply", "supplySignature", "evidenceId", "guardAudit", "guardRoot", "guardAnchor",
            "guardEvent", "receipt", "receiptAnchor", "witnessQuorum", "timestamp", "timestampPresent",
        }
        self.assertEqual(set(result["checks"]), expected_checks)
        self.assertTrue(all(result["checks"].values()))
        assurance = result["assurance"]
        self.assertTrue(assurance["selfConsistent"])
        self.assertTrue(assurance["supplySigned"])
        self.assertTrue(assurance["guardAnchored"])
        self.assertTrue(assurance["witnessed"])
        self.assertTrue(assurance["timestamped"] if "timestamp" in self.valid_pack else False)
        self.assertEqual(assurance["witnesses"]["threshold"], 2)
        self.assertGreaterEqual(assurance["witnesses"]["distinct"], 2)
        self.assertEqual(assurance["witnesses"]["keyIds"][:assurance["witnesses"]["distinct"]], assurance["witnesses"]["keyIds"])
        self.assertEqual(result["evidenceId"], self.valid_pack["evidenceId"])
        self.assertEqual(result["timestampPresent"], "timestamp" in self.valid_pack)
        self.assertEqual(result["verifier"], "python-stdlib")

    def test_result_is_deterministic(self):
        first = json.dumps(self.verify(self.pack()), sort_keys=True)
        second = json.dumps(self.verify(self.pack()), sort_keys=True)
        self.assertEqual(first, second)

    def test_without_expected_params_still_verifies(self):
        result = v.verify_evidence_pack(self.valid_pack, build_v2_options(self.keys, self.now_ms, expected_params_present=False))
        self.assertTrue(result["ok"], result["errors"])

    # ---------- supply ----------
    def test_supply_signature_flip(self):
        pack = self.pack()
        pack["supply"]["signature"]["value"] = flip_b64url_char(pack["supply"]["signature"]["value"], 10)
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["supply-signature-invalid"])
        self.assert_only_check_failed(result, ["supplySignature"])

    def test_supply_signature_missing(self):
        pack = self.pack()
        pack["supply"].pop("signature")
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["supply-signature-missing"])
        self.assertTrue(result["checks"]["supply"])
        self.assertFalse(result["checks"]["supplySignature"])

    def test_supply_signature_shape_errors(self):
        pack = self.pack()
        pack["supply"]["signature"]["alg"] = "ES256"
        result = self.verify(pack)
        self.assertEqual(codes_of(result), ["supply-signature-invalid"])
        self.assertIn("alg", messages_of(result)[0])
        pack = self.pack()
        pack["supply"]["signature"]["extra"] = 1
        result = self.verify(pack)
        self.assertEqual(codes_of(result), ["supply-signature-invalid"])
        self.assertIn("unknown member", messages_of(result)[0])

    def test_supply_key_swapped(self):
        wrong = v.parse_public_key({"kty": "OKP", "crv": "Ed25519", "x": v.b64url_encode(bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"))})
        self.assertIsNone(wrong["problem"])
        result = self.verify(self.pack(), supply_key=wrong)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["supply-signature-invalid"])
        self.assert_only_check_failed(result, ["supplySignature"])

    def test_supply_body_edit(self):
        pack = self.pack()
        pack["supply"]["findings"][0]["message"] = "tampered"
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["supply-digest-mismatch"])
        self.assertTrue(result["checks"]["supplySignature"])
        self.assert_only_check_failed(result, ["supply"])

    def test_supply_digest_edit(self):
        pack = self.pack()
        pack["supply"]["attestationDigest"] = "a" * 64
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        codes = codes_of(result)
        self.assertIn("supply-digest-mismatch", codes)
        self.assertIn("supply-signature-invalid", codes)
        self.assertIn("evidence-id-mismatch", codes)
        self.assertIn("evidence-witness-quorum-failed", codes)

    def test_supply_resigned_with_wrong_key(self):
        material = self.private("supply")
        pack = self.pack()
        # Re-sign correctly with the fixture key first: still valid (sanity of test signer).
        resign_supply(pack, material)
        self.assertTrue(self.verify(pack)["ok"])
        # Now replace the signature with one made by a different (derived-at-runtime,
        # test-only) Ed25519 seed: same shape, wrong key.
        wrong_seed = hashlib.sha256(b"python-verifier-test-only-wrong-key").digest()
        wrong_signature = ed25519_sign_seed(wrong_seed, (v.SUPPLY_SIGNATURE_PREFIX + pack["supply"]["attestationDigest"]).encode("utf-8"))
        self.assertNotEqual(ed25519_public_from_seed(wrong_seed), material["seed"] and ed25519_public_from_seed(material["seed"]))
        pack["supply"]["signature"]["value"] = v.b64url_encode(wrong_signature)
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["supply-signature-invalid"])

    # ---------- evidenceId / envelope ----------
    def test_evidence_id_tamper(self):
        pack = self.pack()
        pack["evidenceId"] = "1" * 64
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        codes = codes_of(result)
        self.assertIn("evidence-id-mismatch", codes)
        self.assertIn("guard-event-missing", codes)
        self.assertIn("evidence-witness-quorum-failed", codes)
        self.assertTrue(result["checks"]["structure"])
        self.assertFalse(result["checks"]["evidenceId"])
        self.assertNotIn("evidenceId", result)

    def test_non_hex_evidence_id(self):
        pack = self.pack()
        pack["evidenceId"] = "not-hex"
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        codes = codes_of(result)
        self.assertIn("invalid-pack", codes)
        self.assertIn("evidence-id-invalid", codes)
        self.assertFalse(result["checks"]["structure"])
        self.assertFalse(result["checks"]["evidenceId"])

    def test_unknown_top_level_member(self):
        pack = self.pack()
        pack["extra"] = {"unexpected": True}
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["invalid-pack"])
        self.assertIn("extra", messages_of(result)[0])
        self.assertFalse(result["checks"]["structure"])
        self.assertTrue(result["checks"]["supply"])
        self.assertTrue(result["checks"]["witnessQuorum"])

    def test_missing_top_level_member(self):
        pack = self.pack()
        pack.pop("receipt")
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertIn("invalid-pack", codes_of(result))
        self.assertFalse(result["checks"]["structure"])

    # ---------- guard audit chain ----------
    def test_guard_event_field_tamper(self):
        pack = self.pack()
        pack["guard"]["audit"][1]["resource"] = "tampered@example.com"
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["guard-chain-invalid"])
        self.assertIn("[hash-mismatch]", messages_of(result)[0])
        self.assert_only_check_failed(result, ["guardAudit", "guardEvent"])
        self.assertTrue(result["checks"]["guardRoot"])
        self.assertTrue(result["checks"]["guardAnchor"])

    def test_guard_event_id_mismatch(self):
        pack = self.pack()
        pack["guard"]["audit"][0]["id"] = "evt-000009"
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["guard-chain-invalid"])
        self.assertIn("[id-mismatch]", messages_of(result)[0])
        self.assert_only_check_failed(result, ["guardAudit", "guardEvent"])

    def test_guard_event_unknown_member(self):
        pack = self.pack()
        pack["guard"]["audit"][0]["extra"] = 1
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["guard-chain-invalid"])
        self.assertIn("[invalid-event]", messages_of(result)[0])
        self.assertIn("unknown member", messages_of(result)[0])
        self.assert_only_check_failed(result, ["guardAudit", "guardEvent"])

    def test_guard_event_missing_optional_core_member(self):
        pack = self.pack()
        pack["guard"]["audit"][0].pop("paramsMasked")
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertIn("guard-chain-invalid", codes_of(result))
        self.assertIn("hash-mismatch", " ".join(messages_of(result)))

    def test_guard_root_tamper(self):
        pack = self.pack()
        pack["guard"]["root"] = "2" * 64
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        codes = codes_of(result)
        self.assertIn("guard-root-mismatch", codes)
        self.assertIn("receipt-anchor-mismatch", codes)
        self.assertIn("guard-anchor-root-mismatch", codes)
        self.assertIn("evidence-witness-quorum-failed", codes)
        self.assertTrue(result["checks"]["guardAudit"])
        self.assertFalse(result["checks"]["guardRoot"])
        self.assertFalse(result["checks"]["guardAnchor"])
        self.assertFalse(result["checks"]["receiptAnchor"])
        self.assertFalse(result["checks"]["witnessQuorum"])

    def test_guard_chain_truncated(self):
        pack = self.pack()
        pack["guard"]["audit"] = pack["guard"]["audit"][:-1]
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        codes = codes_of(result)
        self.assertIn("guard-root-mismatch", codes)
        self.assertIn("guard-anchor-chain-length-mismatch", codes)
        self.assertIn("guard-event-missing", codes)
        self.assertTrue(result["checks"]["guardAudit"])
        self.assertFalse(result["checks"]["guardRoot"])
        self.assertFalse(result["checks"]["guardAnchor"])
        self.assertFalse(result["checks"]["guardEvent"])

    # ---------- guard anchor ----------
    def test_guard_anchor_missing(self):
        pack = self.pack()
        pack["guard"].pop("anchor")
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["guard-anchor-missing"])
        self.assert_only_check_failed(result, ["guardAnchor"])

    def test_guard_anchor_unknown_member_and_id(self):
        pack = self.pack()
        pack["guard"]["anchor"]["extra"] = 1
        result = self.verify(pack)
        self.assertEqual(codes_of(result), ["guard-anchor-invalid"])
        self.assertIn("unknown member", messages_of(result)[0])
        self.assert_only_check_failed(result, ["guardAnchor"])
        pack = self.pack()
        pack["guard"]["anchor"]["signer"]["keyId"] = "other-signer"
        result = self.verify(pack)
        self.assertEqual(codes_of(result), ["guard-anchor-signature-invalid"])
        self.assertFalse(result["checks"]["guardAnchor"])

    def test_guard_anchor_wrong_key(self):
        pack = self.pack()
        result = self.verify(pack, guard_key=self.keys["issuer"])
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["guard-anchor-signature-invalid"])
        self.assert_only_check_failed(result, ["guardAnchor"])

    def test_guard_anchor_root_mismatch_resigned(self):
        guard_material = self.private("guard")
        pack = self.pack()
        anchor = pack["guard"]["anchor"]
        anchor["auditRoot"] = "4" * 64
        resign_anchor(anchor, guard_material)
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["guard-anchor-root-mismatch"])
        self.assert_only_check_failed(result, ["guardAnchor"])

    def test_guard_anchor_issued_in_future_resigned(self):
        guard_material = self.private("guard")
        pack = self.pack()
        anchor = pack["guard"]["anchor"]
        anchor["issuedAt"] = v._ms_to_canonical(self.now_ms + 3600 * 1000)
        resign_anchor(anchor, guard_material)
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["guard-anchor-issued-in-future"])
        self.assert_only_check_failed(result, ["guardAnchor"])

    # ---------- guard event approval link / receipt ----------
    def test_wrong_issuer_key(self):
        pack = self.pack()
        result = self.verify(pack, issuer_key=self.keys["approver"])
        self.assertFalse(result["ok"])
        self.assertIn("receipt-invalid", codes_of(result))
        self.assertIn("[signature-invalid]", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["receipt"])

    def test_wrong_approver_key(self):
        pack = self.pack()
        result = self.verify(pack, approver_key=self.keys["issuer"])
        self.assertFalse(result["ok"])
        self.assertIn("receipt-invalid", codes_of(result))
        self.assertIn("[approval-signature-invalid]", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["receipt"])
        self.assertTrue(result["checks"]["timestamp"])
        self.assertTrue(result["checks"]["witnessQuorum"])

    def test_receipt_body_edit(self):
        pack = self.pack()
        pack["receipt"]["body"]["action"]["resource"] = "mallory@example.com"
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        codes = codes_of(result)
        self.assertIn("receipt-invalid", codes)
        self.assertIn("[signature-invalid]", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["receipt"])
        self.assertFalse(result["checks"]["witnessQuorum"])  # receiptDigest changed

    def test_receipt_audit_anchor_edit(self):
        pack = self.pack()
        pack["receipt"]["body"]["auditAnchor"] = "3" * 64
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        codes = codes_of(result)
        self.assertIn("receipt-anchor-mismatch", codes)
        self.assertIn("receipt-invalid", codes)
        self.assertFalse(result["checks"]["receiptAnchor"])

    def test_approval_tamper(self):
        pack = self.pack()
        pack["receipt"]["body"]["approval"]["payload"]["paramsFingerprint"] = "5" * 64
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        codes = codes_of(result)
        self.assertIn("receipt-invalid", codes)
        self.assertIn("[signature-invalid]", " ".join(messages_of(result)))
        self.assertIn("evidence-witness-quorum-failed", codes)
        self.assertIn("timestamp-invalid", codes)
        self.assertFalse(result["checks"]["receipt"])
        self.assertFalse(result["checks"]["witnessQuorum"])
        self.assertFalse(result["checks"]["timestamp"])

    def test_approval_expired_at_now(self):
        approval = self.valid_pack["receipt"]["body"].get("approval")
        if not isinstance(approval, dict):
            self.skipTest("fixture receipt embeds no approval")
        expires_ms = v.canonical_timestamp_to_ms(approval["payload"]["expiresAt"])
        result = v.verify_evidence_pack(self.valid_pack, build_v2_options(self.keys, expires_ms))
        self.assertFalse(result["ok"])
        self.assertIn("receipt-invalid", codes_of(result))
        self.assertIn("[approval-expired]", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["receipt"])
        self.assertTrue(result["checks"]["supplySignature"])
        self.assertTrue(result["checks"]["guardAnchor"])
        self.assertTrue(result["checks"]["timestamp"])
        self.assertTrue(result["checks"]["witnessQuorum"])

    def test_approval_required_for_approval_pack_is_default(self):
        # require_approval False still accepts an approval-bearing receipt.
        result = self.verify(self.pack(), require_approval=False)
        self.assertTrue(result["ok"], result["errors"])

    def test_expected_params_mismatch(self):
        options = build_v2_options(self.keys, self.now_ms)
        options["expected_params"] = {"to": "mallory@example.com"}
        result = v.verify_evidence_pack(self.pack(), options)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["receipt-invalid"])
        self.assertIn("[params-mismatch]", messages_of(result)[0])
        self.assert_only_check_failed(result, ["receipt"])

    def test_approval_link_tamper_resigned_chain(self):
        # Remove the approvalId from the executed event, rehash the chain and re-anchor
        # everything with the fixture's test-only private keys: the pack is otherwise
        # consistent and only the approval link is wrong.
        guard_material = self.private("guard")
        issuer_material = self.private("issuer")
        approvals = self.valid_pack["receipt"]["body"].get("approval")
        if not isinstance(approvals, dict) or not isinstance(approvals.get("payload"), dict):
            self.skipTest("fixture receipt embeds no approval")
        pack = self.pack()
        presented = pack["receipt"]["body"]["approval"]["payload"].get("approvalId")
        executed = None
        for event in pack["guard"]["audit"]:
            if event.get("type") == "executed":
                executed = event
                break
        if executed is None:
            self.skipTest("fixture has no executed guard event")
        if not isinstance(executed.get("approvalId"), str) or executed["approvalId"] != presented:
            self.skipTest("fixture executed event approvalId does not equal receipt approval id")
        executed.pop("approvalId")
        new_root = rehash_guard_chain(pack)
        pack["guard"]["anchor"]["auditRoot"] = new_root
        pack["guard"]["anchor"]["chainLength"] = len(pack["guard"]["audit"])
        resign_anchor(pack["guard"]["anchor"], guard_material)
        pack["receipt"]["body"]["auditAnchor"] = new_root
        resign_receipt(pack["receipt"], issuer_material)
        new_receipt_digest = v.fingerprint(pack["receipt"]["body"])
        for index, statement in enumerate(pack["witnesses"]):
            witness_material = private_for(self.materials, self.keys["witnesses"].get(statement["witness"]["keyId"]))
            if witness_material is None:
                self.skipTest("fixture does not commit private keys for all witnesses")
            statement["guardRoot"] = new_root
            statement["receiptDigest"] = new_receipt_digest
            resign_statement(statement, witness_material)
        if "timestamp" in pack:
            pack.pop("timestamp")  # the old token binds the old receipt digest; absent is allowed
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["approval-link-mismatch"])
        self.assertTrue(result["checks"]["guardAudit"])
        self.assertTrue(result["checks"]["guardAnchor"])
        self.assertTrue(result["checks"]["receipt"])
        self.assertTrue(result["checks"]["witnessQuorum"])
        self.assert_only_check_failed(result, ["guardEvent"])

    def test_guard_event_unknown_member_resigned_chain(self):
        # Add an unknown member, rehash and re-sign everything else: strict members alone fail it.
        guard_material = self.private("guard")
        issuer_material = self.private("issuer")
        pack = self.pack()
        pack["guard"]["audit"][0]["extra"] = "unexpected"
        new_root = rehash_guard_chain(pack)
        anchor = pack["guard"]["anchor"]
        anchor["auditRoot"] = new_root
        anchor["chainLength"] = len(pack["guard"]["audit"])
        resign_anchor(anchor, guard_material)
        pack["receipt"]["body"]["auditAnchor"] = new_root
        resign_receipt(pack["receipt"], issuer_material)
        new_receipt_digest = v.fingerprint(pack["receipt"]["body"])
        for statement in pack["witnesses"]:
            witness_material = private_for(self.materials, self.keys["witnesses"].get(statement["witness"]["keyId"]))
            if witness_material is None:
                self.skipTest("fixture does not commit private keys for all witnesses")
            statement["guardRoot"] = new_root
            statement["receiptDigest"] = new_receipt_digest
            resign_statement(statement, witness_material)
        if "timestamp" in pack:
            pack.pop("timestamp")
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["guard-chain-invalid"])
        self.assertIn("[invalid-event]", messages_of(result)[0])
        self.assertIn("unknown member", messages_of(result)[0])
        self.assertTrue(result["checks"]["guardRoot"])
        self.assertTrue(result["checks"]["guardAnchor"])
        self.assertTrue(result["checks"]["receipt"])
        self.assertTrue(result["checks"]["receiptAnchor"])
        self.assertTrue(result["checks"]["witnessQuorum"])
        self.assert_only_check_failed(result, ["guardAudit", "guardEvent"])

    # ---------- witness quorum ----------
    def test_witness_threshold_too_high(self):
        result = self.verify(self.pack(), witness_threshold=len(self.valid_pack["witnesses"]) + 1)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["evidence-witness-quorum-failed"])
        self.assertIn("threshold-not-met", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["witnessQuorum"])
        self.assertEqual(result["assurance"]["witnesses"]["distinct"], len(self.valid_pack["witnesses"]))

    def test_witness_quorum_dropped_below_threshold(self):
        witnesses = self.valid_pack["witnesses"]
        if len(witnesses) < 2:
            self.skipTest("fixture has fewer than 2 witness statements")
        pack = self.pack()
        pack["witnesses"] = [witnesses[0]]
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["evidence-witness-quorum-failed"])
        self.assertIn("threshold-not-met", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["witnessQuorum"])
        self.assert_only_check_failed(result, ["witnessQuorum"])
        self.assertEqual(result["assurance"]["witnesses"]["distinct"], 1)
        self.assertEqual(result["assurance"]["witnesses"]["keyIds"], [witnesses[0]["witness"]["keyId"]])

    def test_witness_quorum_two_of_three_still_verifies(self):
        witnesses = self.valid_pack["witnesses"]
        if len(witnesses) < 3:
            self.skipTest("fixture has fewer than 3 witness statements")
        pack = self.pack()
        pack["witnesses"] = [witnesses[0], witnesses[1]]
        result = self.verify(pack)
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(result["assurance"]["witnesses"]["distinct"], 2)

    def test_witness_duplicate_statement(self):
        witnesses = self.valid_pack["witnesses"]
        if len(witnesses) < 2:
            self.skipTest("fixture has fewer than 2 witness statements")
        pack = self.pack()
        pack["witnesses"] = [witnesses[0], witnesses[0], witnesses[1]]
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(set(codes_of(result)), {"evidence-witness-quorum-failed"})
        self.assertIn("duplicate signer", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["witnessQuorum"])

    def test_witness_unknown_member(self):
        pack = self.pack()
        pack["witnesses"][0]["extra"] = 1
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["evidence-witness-quorum-failed"])
        self.assertIn("unknown member", " ".join(messages_of(result)))
        self.assertIn("evidence-witness-malformed", " ".join(messages_of(result)))

    def test_witness_signature_flip(self):
        pack = self.pack()
        pack["witnesses"][0]["signature"]["value"] = flip_b64url_char(pack["witnesses"][0]["signature"]["value"], 8)
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["evidence-witness-quorum-failed"])
        self.assertIn("evidence-witness-signature-invalid", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["witnessQuorum"])

    def test_witness_head_mismatch_resigned(self):
        witness_material = self.private_for_witness(self.valid_pack["witnesses"][0]["witness"]["keyId"])
        pack = self.pack()
        pack["witnesses"][0]["evidenceId"] = "6" * 64
        resign_statement(pack["witnesses"][0], witness_material)
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(set(codes_of(result)), {"evidence-witness-quorum-failed"})
        self.assertIn("evidence-witness-evidence-id-mismatch", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["witnessQuorum"])
        self.assertEqual(result["assurance"]["witnesses"]["distinct"], len(self.valid_pack["witnesses"]) - 1)

    def test_witness_wrong_pinned_key(self):
        first_key_id = self.valid_pack["witnesses"][0]["witness"]["keyId"]
        witness_keys = dict(self.keys["witnesses"])
        # Pin a different witness key under the first keyId.
        others = [record for key_id, record in witness_keys.items() if key_id != first_key_id]
        if not others:
            self.skipTest("need a second witness key")
        witness_keys[first_key_id] = others[0]
        result = self.verify(self.pack(), witness_keys=witness_keys)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["evidence-witness-quorum-failed"])
        self.assertIn("evidence-witness-signature-invalid", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["witnessQuorum"])

    def test_witness_duplicate_key_material_under_two_keyids(self):
        first = self.valid_pack["witnesses"][0]
        key_id = first["witness"]["keyId"]
        material = private_for(self.materials, self.keys["witnesses"].get(key_id))
        if material is None:
            self.skipTest("fixture does not commit a private test key for the first witness")
        alias = "witness-1-alias"
        pack = self.pack()
        clone = copy.deepcopy(pack["witnesses"][0])
        clone["witness"]["keyId"] = alias
        if "id" in clone["witness"]:
            clone["witness"]["id"] = clone["witness"]["id"] + "-alias"
        resign_statement(clone, material)
        pack["witnesses"].append(clone)
        witness_keys = dict(self.keys["witnesses"])
        witness_keys[alias] = self.keys["witnesses"][key_id]
        result = self.verify(pack, witness_keys=witness_keys, witness_threshold=2)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["evidence-witness-quorum-failed"])
        self.assertIn("same pinned witness key material", " ".join(messages_of(result)))
        self.assertIn("duplicate signer", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["witnessQuorum"])

    def test_witness_issued_in_future_resigned(self):
        first = self.valid_pack["witnesses"][0]
        key_id = first["witness"]["keyId"]
        material = private_for(self.materials, self.keys["witnesses"].get(key_id))
        if material is None:
            self.skipTest("fixture does not commit a private test key for the first witness")
        pack = self.pack()
        pack["witnesses"][0]["issuedAt"] = v._ms_to_canonical(self.now_ms + 3600 * 1000)
        resign_statement(pack["witnesses"][0], material)
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["evidence-witness-quorum-failed"])
        self.assertIn("evidence-witness-issued-in-future", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["witnessQuorum"])

    def test_witness_key_id_unknown(self):
        pack = self.pack()
        pack["witnesses"][0]["witness"]["keyId"] = "witness-unknown"
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["evidence-witness-quorum-failed"])
        self.assertIn("evidence-witness-key-missing", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["witnessQuorum"])

    def test_witnesses_empty(self):
        pack = self.pack()
        pack["witnesses"] = []
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["evidence-witness-quorum-failed"])
        self.assertFalse(result["checks"]["witnessQuorum"])
        self.assertTrue(result["checks"]["structure"])

    # ---------- timestamp ----------
    def test_timestamp_absent_is_allowed(self):
        if "timestamp" not in self.valid_pack:
            self.skipTest("fixture carries no timestamp")
        pack = self.pack()
        pack.pop("timestamp")
        result = self.verify(pack, tsa_key=None)
        self.assertTrue(result["ok"], result["errors"])
        self.assertTrue(result["checks"]["timestamp"])
        self.assertFalse(result["checks"]["timestampPresent"])
        self.assertFalse(result["assurance"]["timestamped"])
        self.assertFalse(result["timestampPresent"])

    def test_timestamp_present_without_tsa_key(self):
        if "timestamp" not in self.valid_pack:
            self.skipTest("fixture carries no timestamp")
        result = self.verify(self.pack(), tsa_key=None)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["tsa-key-missing"])
        self.assertFalse(result["checks"]["timestamp"])
        self.assertTrue(result["checks"]["timestampPresent"])
        self.assert_only_check_failed(result, ["timestamp"])

    def test_timestamp_token_signature_tamper(self):
        pack = self.pack()
        token = pack.get("timestamp", {}).get("token")
        if not isinstance(token, str):
            self.skipTest("fixture carries no timestamp")
        raw = bytearray(v.b64_standard_decode_strict(token))
        raw[-1] ^= 0x01
        pack["timestamp"]["token"] = base64.b64encode(bytes(raw)).decode("ascii")
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["timestamp-invalid"])
        self.assertIn("timestamp-", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["timestamp"])
        self.assert_only_check_failed(result, ["timestamp"])

    def test_timestamp_token_truncated(self):
        pack = self.pack()
        token = pack.get("timestamp", {}).get("token")
        if not isinstance(token, str):
            self.skipTest("fixture carries no timestamp")
        raw = v.b64_standard_decode_strict(token)
        pack["timestamp"]["token"] = base64.b64encode(raw[: len(raw) // 2]).decode("ascii")
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["timestamp-invalid"])
        self.assertIn("timestamp-token-malformed", " ".join(messages_of(result)))
        self.assertFalse(result["checks"]["timestamp"])

    def test_timestamp_receipt_digest_mismatch(self):
        pack = self.pack()
        if not isinstance(pack.get("timestamp"), dict):
            self.skipTest("fixture carries no timestamp")
        pack["timestamp"]["receiptDigest"] = "7" * 64
        result = self.verify(pack)
        self.assertFalse(result["ok"])
        self.assertEqual(set(codes_of(result)), {"timestamp-invalid"})
        joined = " ".join(messages_of(result))
        self.assertIn("timestamp-receipt-digest-mismatch", joined)
        self.assertIn("timestamp-imprint-mismatch", joined)
        self.assertFalse(result["checks"]["timestamp"])

    def test_timestamp_wrong_tsa_key(self):
        if "timestamp" not in self.valid_pack:
            self.skipTest("fixture carries no timestamp")
        result = self.verify(self.pack(), tsa_key=self.keys["issuer"])
        self.assertFalse(result["ok"])
        self.assertEqual(codes_of(result), ["timestamp-invalid"])
        joined = " ".join(messages_of(result))
        self.assertTrue("timestamp-signature-invalid" in joined or "timestamp-key-invalid" in joined, joined)
        self.assertFalse(result["checks"]["timestamp"])

    # ---------- options / key errors ----------
    def test_missing_v2_keys(self):
        pack = self.pack()
        base = build_v2_options(self.keys, self.now_ms)
        cases = [
            ({"supply_key": None}, "supply-key-missing"),
            ({"guard_key": None}, "guard-key-missing"),
            ({"witness_keys": None}, "witness-keys-missing"),
            ({"witness_threshold": None}, "witness-threshold-invalid"),
            ({"witness_threshold": 0}, "witness-threshold-invalid"),
            ({"issuer_key": None}, "issuer-key-missing"),
        ]
        for override, code in cases:
            options = dict(base)
            options.update(override)
            result = v.verify_evidence_pack(pack, options)
            self.assertFalse(result["ok"])
            self.assertIn(code, codes_of(result), "override %r" % (override,))

    def test_missing_tsa_key_only_matters_with_timestamp(self):
        if "timestamp" not in self.valid_pack:
            self.skipTest("fixture carries no timestamp")
        pack = self.pack()
        pack.pop("timestamp")
        result = v.verify_evidence_pack(pack, build_v2_options(self.keys, self.now_ms, tsa_key=None))
        self.assertTrue(result["ok"], result["errors"])

    def test_invalid_key_file_never_used_as_pin(self):
        # A private key record is rejected at key-file load time (usage error).
        private_files = list(self.keys_dir.glob("*private*.json"))
        if not private_files:
            self.skipTest("fixture commits no private key files")
        pack_path = self.pack_path
        args = [sys.executable, str(SCRIPT), str(pack_path), "--issuer-key", str(private_files[0])]
        result = subprocess.run(args, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")

    # ---------- CLI on the fixture ----------
    def cli_args(self, pack_path, **overrides):
        keys = self.keys
        args = [
            sys.executable, str(SCRIPT), str(pack_path),
            "--issuer-key", str(keys["issuer"]["file"]),
            "--approver-key", str(keys["approver"]["file"]),
            "--supply-key", str(keys["supply"]["file"]),
            "--guard-key", str(keys["guard"]["file"]),
            "--now", self.now_iso,
            "--require-approval",
            "--json",
        ]
        for key_id, record in sorted(keys["witnesses"].items()):
            args.extend(["--witness-key", "%s=%s" % (key_id, record["file"])])
        args.extend(["--witness-threshold", "2"])
        if keys.get("tsa") is not None:
            args.extend(["--tsa-key", str(keys["tsa"]["file"])])
        if self.expected_params_present:
            args.extend(["--expected-params", str(self.expected_params_path)])
        if overrides.get("drop_tsa"):
            index = args.index("--tsa-key")
            del args[index:index + 2]
        return args

    def test_cli_valid_pack(self):
        args = self.cli_args(self.pack_path)
        first = subprocess.run(args, capture_output=True, text=True, encoding="utf-8")
        second = subprocess.run(args, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(first.returncode, 0, first.stderr + first.stdout)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(len(first.stdout.strip().splitlines()), 1)
        result = json.loads(first.stdout)
        self.assertTrue(result["ok"])
        self.assertEqual(result["verifier"], "python-stdlib")
        self.assertEqual(result["evidenceVersion"], 2)
        self.assertTrue(result["checks"]["timestampPresent"] if "timestamp" in self.valid_pack else True)
        self.assertEqual(first.stderr, "")

    def test_cli_tampered_pack_exit_1(self):
        pack = self.pack()
        pack["supply"]["signature"]["value"] = flip_b64url_char(pack["supply"]["signature"]["value"], 10)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "tampered.json"
            path.write_text(json.dumps(pack), encoding="utf-8")
            result = subprocess.run(self.cli_args(path), capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(result.returncode, 1)
        parsed = json.loads(result.stdout)
        self.assertFalse(parsed["ok"])
        self.assertEqual([e["code"] for e in parsed["errors"]], ["supply-signature-invalid"])
        self.assertEqual(result.stderr, "")

    def test_cli_missing_tsa_key_with_timestamp(self):
        if "timestamp" not in self.valid_pack:
            self.skipTest("fixture carries no timestamp")
        result = subprocess.run(self.cli_args(self.pack_path, drop_tsa=True), capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(result.returncode, 1)
        parsed = json.loads(result.stdout)
        self.assertFalse(parsed["ok"])
        self.assertIn("tsa-key-missing", [e["code"] for e in parsed["errors"]])

    def test_fixture_tampered_directory(self):
        tampered_dir = self.fixture_dir / "tampered"
        if not tampered_dir.is_dir():
            self.skipTest("fixture has no tampered/ directory")
        packs = sorted(tampered_dir.glob("*.json"))
        if not packs:
            self.skipTest("fixture tampered/ directory is empty")
        for path in packs:
            result = v.verify_evidence_pack(_read_json(path), self.options())
            self.assertFalse(result["ok"], "%s unexpectedly verified" % path.name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
