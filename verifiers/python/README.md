# Independent Python verifier for Omni Evidence Packs (`python-stdlib`)

`verify_evidence_pack.py` is a **standard-library-only Python 3.10+ verifier** for
Omni Evidence Pack `evidenceVersion` 1 and 2. It is an independent implementation
in a second language of the verification rules defined by the omni-receipt
TypeScript reference implementation (0.6.0) and the Round-2 upgrade contract.

> **Honest framing: this is a same-author, second-language implementation — a
> cross-language consistency check, not a third-party audit.** It was written
> from the specification by the same author as the TypeScript verifier. A
> disagreement between the two implementations is a useful bug signal; agreement
> is not independent assurance that the specification or the trust model is
> right. The official threat model and limitations are in
> [`omni-receipt/SPEC.md`](../../../omni-receipt/SPEC.md) and the fixtures'
> READMEs.

The verifier is **stdlib-only** (`argparse`, `base64`, `hashlib`, `json`,
`datetime`, `re`, `decimal`, `math`, `time`; see the import list in the source),
has **no third-party packages**, makes **no network calls**, starts **no
subprocesses**, and **does not import the TypeScript code or agent-supply's
Ed25519 module** at runtime. Ed25519 (RFC 8032), ECDSA P-256 (IEEE-P1363 `r||s`
over SHA-256), RSA PKCS#1 v1.5 SHA-256 verification and the minimal DER/CMS
parser for RFC 3161 tokens are implemented in pure Python in the single file.

All keys in the fixtures and in the demo are **test-only keys** (fixed/committed
or generated ephemerally under `out/keys`). Never use them in production and
never trust a pack signed by them. This repository contains **no private keys**.

---

## What it verifies

The verifier fails closed: `ok` is true only when every required check is true
and no errors were recorded. Malformed input never raises — it produces
`ok: false` with errors (or exit code 2 for usage/IO problems).

### Shared primitives

- **Canonical JSON** = `json.dumps(value, ensure_ascii=False, sort_keys=True,
  separators=(",", ":"))` over JSON data, with JavaScript-compatible key order
  (UTF-16 code units) and number formatting; SHA-256 hex over its UTF-8 bytes.
  The Python implementation fails closed on duplicate object keys, `NaN`/
  `Infinity`, lone surrogates and integers outside the JS safe range (these are
  not canonicalisable JSON data; the TypeScript parser would accept duplicate
  keys / round large integers, so this is deliberately stricter).
- **Pinned public keys** from CLI key files (see "Key files" below): EC P-256
  `{kty:'EC', crv:'P-256', x, y}`, OKP Ed25519 `{kty:'OKP', crv:'Ed25519', x}`,
  or RSA `{kty:'RSA', n, e}`. Private key material is rejected (a key file
  carrying `d`/`privateKeyJwk`/`private_key`/`seed` is a usage error).
  Trust comes only from the pinned key material, never from `keyId` labels
  inside the artefacts; `keyId` expectations are label checks.

### evidenceVersion 1 (7 checks)

- `supply` — agent-supply attestation structure (strict member sets), verdict
  rule (`pass` by default), and `attestationDigest === sha256(canonicalJson(
  supply minus attestationDigest))`.
- `evidenceId` — `evidenceId === sha256(canonicalJson({action,
  paramsFingerprint, supplyDigest}))` where `action`/`paramsFingerprint` come
  from the receipt action and `supplyDigest` from the supply attestation.
- `guardAudit` — omni-guard-compatible audit chain: seq from 1, 64-zero genesis
  `prevHash`, hash over the exact 20 hashed keys (`evidenceId` included only
  when present in the event), `hash` matches, chain links intact. The v1 path
  keeps the frozen 0.5.0 behaviour: `id` format and unknown event members are
  **not** checked.
- `guardRoot` — `guard.root` equals the last event hash (or the genesis hash
  for an empty chain).
- `guardEvent` — a matching executed/success event exists with
  `evidenceId === pack.evidenceId`, the receipt's `action.action`,
  `action.service` and `action.paramsFingerprint`, and the approval link (event
  `approvalId === approval.payload.approvalId` when the receipt embeds an
  approval; no `approvalId` for an auto-allowed receipt).
- `receipt` — receipt format v1: structure, canonical body digest, ES256 issuer
  signature over `"omni-receipt-v1:receipt:" + digest`, issuer `keyId`
  expectation, `outcome.finishedAt >= outcome.startedAt`, expected-params
  fingerprint, `--require-approval`, and (when embedded) the approval
  attestation: structure, ES256 approver signature over
  `"omni-receipt-v1:approval:" + canonicalJson(payload)`, approver key
  presence/validity/`keyId`, validity window (`approvedAt < expiresAt`),
  freshness at `now` (`now < expiresAt`), action/actor/service/resource/params
  binding, and execution-time validity (`approvedAt <= outcome.startedAt <
  expiresAt`). Errors are reported as `receipt-invalid` with message
  `[<receipt-error-code>] ...`, mirroring the TypeScript evidence verifier.
- `receiptAnchor` — `receipt.body.auditAnchor === guard.root`.

`checks` for a v1 pack is exactly those seven keys.

### evidenceVersion 2 (all v1 checks plus)

- `structure` — strict top-level members (exactly `evidenceVersion`,
  `evidenceId`, `supply`, `guard`, `receipt`, `witnesses`, optional
  `timestamp`), required members present, container types, 64-hex `evidenceId`.
- `supplySignature` — Ed25519 (RFC 8032) signature in `supply.signature`
  (`{alg:'Ed25519', keyId, value}`, strict members; 64-byte unpadded base64url)
  over UTF-8 `"agent-supply-v1:attestation:" + attestationDigest` with the
  pinned Ed25519 supply key. The supply digest body excludes BOTH
  `attestationDigest` and `signature`, so signing does not change the digest /
  supplyDigest / evidenceId. `supplySignature` does **not** require the body
  digest to match — a body edit fails `supply` via `supply-digest-mismatch`
  while `supplySignature` stays true.
- `guardAudit` — strict chain: additionally every event has only known members
  (reject unknown top-level event members → `guard-chain-invalid` with
  `[invalid-event]`) and `id === "evt-" + seq padded to 6 digits`
  (`[id-mismatch]`).
- `guardEvent` — matching executed/success + approval link **and** the strict
  chain check ok (a matching event does not count when the chain is invalid).
- `guardAnchor` — `guard.anchor` (strict members; unknown members and bad
  envelopes rejected): `anchorVersion === 1`, 64-hex `auditRoot`, integer
  `chainLength >= 0`, canonical `issuedAt`, `signer.keyId`, ES256 signature
  over `"omni-receipt-v1:guard-anchor:" + sha256(canonicalJson(body without
  signature))` with the pinned P-256 guard key; `auditRoot === guard.root`;
  `chainLength === len(guard.audit)`; `issuedAt <= now`; expected signer keyId
  (internal API). Errors map to `guard-anchor-signature-invalid`,
  `guard-anchor-root-mismatch`, `guard-anchor-chain-length-mismatch`,
  `guard-anchor-issued-in-future`, `guard-anchor-signer-key-id-mismatch` and
  `guard-anchor-invalid`; missing anchor → `guard-anchor-missing`.
- `witnessQuorum` — `witnesses` non-empty; every statement strict
  (exactly the 9 members, `evidenceWitnessVersion 1`, `kind "evidence-pack"`,
  64-hex `evidenceId`/`supplyDigest`/`guardRoot`/`receiptDigest`, canonical
  `issuedAt <= now`, `witness {keyId, id?, name?}`, ES256 signature
  `{alg:'ES256', value}` over `"omni-receipt-v1:evidence-witness:" +
  sha256(canonicalJson(body without signature))`); each `witness.keyId` must
  map to a pinned P-256 witness key; every supplied statement must verify;
  all must agree with the pack-derived head values (`pack.evidenceId`,
  `supply.attestationDigest`, `guard.root`, `receiptDigest(pack.receipt)`);
  distinctness is enforced over pinned key material fingerprint, `keyId` and
  `witness.id` (a duplicate is reported, not counted, and the quorum fails
  closed); threshold is an integer >= 1 and must be met by the counted
  statements. All witness failures are reported as
  `evidence-witness-quorum-failed` with the underlying code in the message.
- `timestamp` — `true` when `timestamp` is absent; when present, RFC 3161
  `timestampVersion 1` evidence is verified against the pinned TSA key:
  `receiptDigest === receiptDigest(receipt)` (canonical receipt-body hash),
  base64 DER TimeStampToken parsed as CMS `ContentInfo/SignedData/TSTInfo`,
  `messageImprint.hashedMessage === sha256(UTF-8(receiptDigest))`,
  `SignedData.version 3`, `TSTInfo.version 1`, SHA-256 digest algorithm,
  `signedAttrs` DER SET OF order + `contentType`/`messageDigest` attributes
  when present, signature over the DER SET OF (`0x31`) `signedAttrs` (or over
  `eContent` when absent), `genTime <= now`. Supported TSA signatures:
  ECDSA P-256 with SHA-256 (`ecdsa-with-SHA256`, DER `r,s`) and RSA PKCS#1 v1.5
  with SHA-256 (`sha256WithRSAEncryption`, modulus >= 2048 bits). Absent
  timestamp makes `timestamp` true and `timestampPresent` false. Present
  timestamp without `--tsa-key` → `tsa-key-missing`. Failures are
  `timestamp-invalid` with `[<underlying-code>] ...`.
- `receiptAnchor` — as v1.

`checks` for a v2 pack is the 7 v1 checks plus `structure`,
`supplySignature`, `guardAnchor`, `witnessQuorum`, `timestamp` and
`timestampPresent` (a presence flag; **`ok` does not require it to be true**).
`assurance` is always present:

```json
{ "selfConsistent": true, "supplySigned": true, "guardAnchored": true,
  "witnessed": true, "timestamped": true,
  "witnesses": { "threshold": 2, "distinct": 3, "keyIds": ["..."] } }
```

`selfConsistent` = `structure && supply && evidenceId && guardAudit &&
guardRoot && guardEvent && receipt && receiptAnchor`; `supplySigned` /
`guardAnchored` / `witnessed` mirror their checks; `timestamped` =
`timestampPresent && timestamp`; `witnesses` is always present in v2 results
(`{threshold, distinct: 0, keyIds: []}` on early failure). For v1 packs only
`selfConsistent` can be true; the four independent-assurance flags are false.

---

## What is NOT verified

Read this before relying on `ok: true`.

- **Honesty of the producers.** The verifier checks consistency under pinned
  keys and the stated rules. It does not prove the supply audit ran honestly, that
  the guard actually executed the action, that the parameters hashed into
  `paramsFingerprint` are the "real" parameters, or that the skill files listed
  in the supply attestation are the bytes that ran. A dishonest host that
  controls the guard and supply can still fabricate artefacts; v2 adds
  independent *signatures/statements* (supply key, guard anchor key, witness
  keys), so a single host key alone is no longer sufficient when those keys are
  held by different parties — but the verifier only enforces the pinned keys it
  is given.
- **Key custody and pinning.** Trust is exactly the set of public keys passed on
  the command line. If a wrong key is pinned, a malicious key is pinned, or a
  witness/TSA key is controlled by the same party as the host, the guarantees
  degrade accordingly. `keyId` labels are not trust anchors.
- **Witness independence in the real world.** The quorum proves that N distinct
  *pinned keys* signed statements over the same evidence head. It does not prove
  the witnesses are organisationally independent, honest, or that they checked
  anything beyond the digest.
- **Timestamp trust (X.509).** No X.509 certificate, chain, validity, name or
  CRL/OCSP validation is done. The token is checked as raw CMS SignedData
  against the pinned TSA key; certificates embedded in a token are ignored.
  `genTime` is the TSA's signed assertion and `genTime <= now` only rejects a
  future assertion — there is no `maxAge` freshness bound in the evidence-pack
  path (the CLI does not expose one). The committed/demo timestamps are produced
  by a test-only local TSA and are not qualified timestamps.
- **v1 packs are unsigned/unauthenticated by design.** A v1 pack never sets
  `supplySigned`, `guardAnchored`, `witnessed` or `timestamped`; it proves only
  internal consistency under the issuer (and approver) keys.
- **Not verified by this file:** receipt chains (`body.chain`, `prevReceipt`),
  receipt revocation/rotation/checkpoint/Merkle proofs, JSON-schema validation,
  policy/risk semantics, or the supply audit itself. The receipt body's
  `version` is checked, but unknown extra signed receipt-body members are
  allowed (they are covered by the issuer signature), matching the receipt
  format rule.
- **Not a sandbox or a security boundary.** The verifier reads files given on
  the command line, including potentially large/hostile JSON and DER input; it
  bounds DER token size (1 MiB) and enforces DER depth/length sanity, but it is
  not hardened against resource exhaustion from very large JSON inputs. Run it
  on inputs you are willing to parse.
- **No production cryptography claims.** The pure-Python public-key operations
  are written for verification clarity/correctness, not constant-time behaviour
  or side-channel resistance; public-key verification handles public data only.
  The reference Ed25519 code in agent-supply is itself documented as
  reference-grade. Ed25519 verification rejects small-order public/nonce points
  and non-canonical encodings (mirroring agent-supply's reference verifier,
  which is stricter than minimal RFC 8032 in the small-order case).
- **No third-party audit.** Same author as the TypeScript reference; the value
  is a second independent codebase/language, not independent review.

---

## CLI

```
python verify_evidence_pack.py <PACK.json>
    --issuer-key FILE [--approver-key FILE] [--supply-key FILE] [--guard-key FILE]
    [--witness-key KEYID=FILE ...] [--witness-threshold N] [--tsa-key FILE]
    [--now ISO] [--require-approval] [--expected-params FILE] [--json]
    [--expect-version {1,2}]
```

- **Exit codes:** `0` = verification ok (`ok: true`); `1` = verification failed
  (`ok: false`, JSON still printed with `--json`); `2` = usage/IO error (unknown
  flag, missing/invalid argument, unreadable or non-JSON pack/key/params file,
  private key material passed as a public key). On exit `2` nothing is printed
  to stdout and the reason goes to stderr.
- `--json` prints **exactly one JSON object** on stdout (nothing else):
  `{ok, evidenceVersion, checks, errors:[{code,message,path?}], verifier:
  "python-stdlib", verifierVersion, assurance, evidenceId?, timestampPresent?}`.
  `evidenceId` is present only when the evidenceId check passed (the recomputed
  value). `timestampPresent` is included as a top-level convenience mirror of
  `checks.timestampPresent` for v2. Without `--json` a short human-readable
  report is printed instead (same exit codes).
- `--now` takes ISO-8601 (`2026-12-17T00:01:00.000Z`, offsets, or `...Z`) or
  epoch milliseconds; it defaults to the current clock. It drives approval
  freshness (`now < expiresAt`), witness `issuedAt <= now`, guard-anchor
  `issuedAt <= now` and timestamp `genTime <= now`.
- `--expected-params FILE` is a raw JSON file with the expected parameters; the
  receipt's `action.paramsFingerprint` must equal its canonical SHA-256
  (a JSON `null` file is a valid expected value).
- `--require-approval` rejects receipts without an embedded approval
  (`[approval-missing]`).
- `--expect-version 1|2` requires the pack's `evidenceVersion` to match
  (mismatch → verification failure with code `unsupported-version`, exit 1).
- `--supply-key`, `--guard-key`, `--witness-key`, `--witness-threshold` and
  `--tsa-key` are required for a v2 pack (missing values produce
  `supply-key-missing` / `guard-key-missing` / `witness-keys-missing` /
  `witness-threshold-invalid` / `tsa-key-missing` errors and `ok: false`, exit
  1). `--approver-key` is required only when the receipt embeds an approval.
- `--witness-key KEYID=FILE` is repeatable; `KEYID` must equal the statement's
  `witness.keyId`. The threshold is an integer >= 1; threshold > number of
  distinct verified statements fails with `evidence-witness-quorum-failed`.
- v1 packs ignore the v2-only key flags (they are simply unused).

### Key files

A key file is JSON. Accepted shapes:

1. a wrapper with `publicKeyJwk` (the omni-receipt public-key files, and the
   demo's `out/keys/*.public.json`):
   `{"name": "...", "role": "issuer", "publicKeyJwk": {"kty": "EC", ...}}`;
2. a raw public JWK at the top level (`{"kty": "EC", "crv": "P-256", ...}` or
   `{"kty": "OKP", "crv": "Ed25519", "x": "..."}`, or RSA);
3. agent-supply's public key file:
   `{"type": "agent-supply-public-key", "public_key": "<unpadded base64url>", ...}`
   (mapped to an Ed25519 OKP JWK).

Private key files (anything containing `d` in the JWK, `privateKeyJwk`,
`private_key`, `seed`, ...) are rejected as usage errors and never used as
pins. For `--issuer-key`/`--approver-key`/`--guard-key`/`--witness-key` a
P-256 EC JWK is required; for `--supply-key` an Ed25519 OKP JWK; for
`--tsa-key` a P-256 EC or RSA JWK (SHA-256 RSA PKCS#1 v1.5, >= 2048-bit).

### Examples

Verify a v1 fixture pack (test-only keys):

```bash
python verify_evidence_pack.py omni-receipt/vectors/evidence-v1/evidence-pack.json \
  --issuer-key omni-receipt/vectors/evidence-v1/keys/test-evidence-issuer-key.public.json \
  --approver-key omni-receipt/vectors/evidence-v1/keys/test-evidence-approver-key.public.json \
  --now 2026-12-17T00:01:00.000Z --require-approval --json
```

Verify the committed v2 fixture (test-only keys; also the command in
`omni-receipt/vectors/evidence-v2/README.md`):

```bash
python verify_evidence_pack.py omni-receipt/vectors/evidence-v2/evidence-pack.json \
  --issuer-key   omni-receipt/vectors/evidence-v2/keys/test-evidence-v2-issuer-key.public.json \
  --approver-key omni-receipt/vectors/evidence-v2/keys/test-evidence-v2-approver-key.public.json \
  --supply-key   omni-receipt/vectors/evidence-v2/keys/test-supply-signing.public.jwk.json \
  --guard-key    omni-receipt/vectors/evidence-v2/keys/test-evidence-v2-guard-anchor-key.public.json \
  --witness-key  test-evidence-v2-witness-1=omni-receipt/vectors/evidence-v2/keys/test-evidence-v2-witness-1.public.json \
  --witness-key  test-evidence-v2-witness-2=omni-receipt/vectors/evidence-v2/keys/test-evidence-v2-witness-2.public.json \
  --witness-key  test-evidence-v2-witness-3=omni-receipt/vectors/evidence-v2/keys/test-evidence-v2-witness-3.public.json \
  --witness-threshold 2 \
  --tsa-key      omni-receipt/vectors/evidence-v2/keys/test-evidence-v2-tsa-key.public.json \
  --now 2026-12-17T00:01:00.000Z --require-approval \
  --expected-params omni-receipt/vectors/evidence-v2/demo-params.json --json
```

The demo runner (`demo/run.mjs`) invokes the verifier exactly like this with
`<python> verifiers/python/verify_evidence_pack.py out/evidence-pack.json
--issuer-key out/keys/issuer.public.json --approver-key
out/keys/approver.public.json --supply-key out/keys/supply.pub --guard-key
out/keys/guard-anchor.public.json --witness-key witness-1=out/keys/witness-1.public.json
... --witness-threshold 2 --tsa-key out/keys/tsa.public.json --now
2026-12-17T10:01:00.000Z --require-approval --expected-params
out/expected-params.json --json` on the valid pack and on tampered packs.

---

## Tests

```bash
python -m unittest discover -s verifiers/python -p 'test_*.py' -v
# or, from this directory:
python -m unittest test_verify_evidence_pack -v
```

The suite is pure-stdlib `unittest` (no pytest, no network) and currently has
**92 tests** (about 10s; counts vary by skips):

- pure crypto and canonical-JSON tests that need no fixture: RFC 8032 vectors,
  contract vector B (Ed25519), Node-24-generated cross-language Ed25519 /
  ECDSA P-256 / RSA vectors, DER ECDSA sign-padding handling (r/s with the top
  bit set), malformed DER rejection, canonical JSON / evidence-identity vector
  A, duplicate-key and `NaN` rejection;
- **v1**: the committed `omni-receipt/vectors/evidence-v1/` packs
  (`evidence-pack.json`, `evidence-pack-auto.json`) verify with `ok: true`, and
  tamper cases fail closed (supply body/verdict/digest, evidenceId, guard event
  field/seq/prevHash, guard root, empty chain, receipt body/anchor, approval
  link, unknown top-level member, wrong issuer/approver key, expired approval,
  expected-params mismatch, missing approval, malformed inputs);
- **v2**: the committed `omni-receipt/vectors/evidence-v2/` real fixture
  verifies (`ok: true`, all 13 checks true, assurance flags true, witnesses
  `{threshold: 2, distinct: 3}`), plus tamper cases: supply signature flip /
  missing / shape / wrong key / body edit / digest edit, evidenceId tamper and
  non-hex evidenceId, guard event field/id/unknown-member/missing-core tamper,
  truncated chain, guard root, guard anchor missing/unknown member/signer
  change/wrong key/root mismatch/issued-in-future (re-signed with the fixture's
  test-only private keys where a valid signature is needed), receipt body /
  anchor / approval / wrong issuer / wrong approver / expired / params
  mismatch, approval-link tamper (re-signed chain), unknown event member with
  re-signed chain, threshold too high, quorum drop to 1 (2-of-3 still passes),
  duplicate statement, duplicate key material under a second keyId, witness
  head mismatch (re-signed), witness issued-in-future (re-signed), unknown
  witness key, wrong pinned witness key, unknown witness member, signature
  flip, empty witnesses, timestamp absent (with and without a TSA key),
  timestamp present without TSA key, token signature flip / truncation,
  receipt-digest mismatch, wrong TSA key, missing v2 keys, invalid key files;
- **CLI**: exit codes 0/1/2, one-JSON-object stdout, deterministic output,
  human output, `--expect-version`, unknown flags and malformed JSON/key files.

**Fixture discovery** (`find_receipt_dir` / `find_v2_fixture`):
- `OMNI_RECEIPT_DIR` env var if set;
- otherwise a sibling `omni-receipt/` (relative to the demo repo root),
  `_deps/omni-receipt` (demo CI layout), or `../omni-receipt`;
- for v2: `omni-receipt/vectors/evidence-v2/` first, else the demo's runtime
  `out/` directory (generated, git-ignored) if it contains a pack + `keys/`;
- `OMNI_EVIDENCE_V2_DIR` overrides the v2 directory.

If neither fixture is available the relevant test class is **skipped** (the
pure crypto/canonical-JSON tests still run). **No private keys are committed in
this repository.** Re-sign tamper tests use private test-only keys that the
sibling omni-receipt fixtures themselves commit (`vectors/evidence-v*/keys`,
clearly labelled test-only) or, for the demo fallback, keys generated at
runtime under git-ignored `out/keys`; when those private keys are absent the
individual re-sign tests skip (`skipTest`) rather than fail or ship keys here.

### Cross-language parity check (scratch, not shipped)

During development the Python verifier was diffed against the TypeScript
reference (`verifyEvidencePack`) on the real v2 fixture across **46 mutation
cases** (valid pack, tampered packs, wrong keys, missing options, timestamp
tampering): `ok`, `evidenceVersion`, every check boolean, the full `assurance`
object (including `witnesses`), `evidenceId` presence/value and the multiset of
error codes were **identical in all 46 cases**. A similar 10-case v1 comparison
(approval/auto packs, wrong issuer, params mismatch, supply body, guard event,
evidenceId, expired approval, unknown top-level member) was identical in every
field. The parity harnesses were development scratch and are not part of this
directory. Parity of **error codes** is intentional; error message text may
differ in wording.

### Reference results

- `omni-receipt` 0.6.0, real v2 fixture (`vectors/evidence-v2`, commit
  `d2b4dce`): `ok: true`, `evidenceVersion: 2`,
  `evidenceId: 74ec5a14ebd2b3f0edb64033f1953d4c5e98a9145680ab882223d27c676d5721`,
  all 13 checks true, assurance all true, witnesses `{threshold: 2,
  distinct: 3, keyIds: [test-evidence-v2-witness-1..3]}`, `timestampPresent:
  true`, exit 0.
- v1 fixtures: `ok: true`, `evidenceId`
  `9a5d9d8d...8cbf90` (approval pack) and `98784ac6...ad5dc2e` (auto pack),
  exit 0.
- Demo `out/evidence-pack.json`: `ok: true`, exit 0; demo tampered
  `supply-signature.json` → `supply-signature-invalid`, exit 1;
  `witness-quorum.json` → `evidence-witness-quorum-failed`, exit 1.

---

## Implementation notes and deliberate strictness

- **Python 3.10+** (developed/tested on CPython 3.11). One file,
  `verify_evidence_pack.py`; the importable API is
  `verify_evidence_pack.verify_evidence_pack(pack_dict, options_dict)` (used by
  the tests) returning the same result shape as the CLI `--json` output.
  `verify_evidence_pack.py` never raises for malformed pack data.
- **No third-party crypto.** Ed25519 verify follows RFC 8032 with the
  small-order/non-canonical-encoding rejections of agent-supply's reference
  verifier; ECDSA P-256 accepts IEEE-P1363 `r||s` signatures (high-S allowed,
  as WebCrypto does) and rejects off-curve/out-of-range keys; RSA uses
  EMSA-PKCS1-v1_5 with SHA-256 and requires a modulus >= 2048 bits. Timestamp
  token ECDSA signatures are DER `SEQUENCE {r,s}` converted to P-256 `r||s`
  (including stripping the DER sign-padding `0x00`); RSA signatures are raw
  PKCS#1 v1.5 bytes. A unit test pins the sign-padding case.
- **Stricter than JSON.parse / some TS paths (fail closed):** duplicate object
  keys, `NaN`/`Infinity`, lone surrogates, integers outside +/-2^53, private
  key files, non-canonical base64url (`=` padding or non-zero trailing bits),
  non-canonical standard base64 for the timestamp token, 2048-bit minimum RSA
  modulus, off-curve pinned P-256 keys, invalid Ed25519 curve points and
  non-canonical DER lengths. Packs accepted by the TypeScript verifier in
  normal use are not affected; malformed input that TS might tolerate as a
  parse error or coerce is rejected here instead.
- **Matching TS semantics that may surprise:** `guardEvent` matching uses
  `pack.evidenceId` (not the recomputed id); witness expected values are
  derived from the pack fields (`pack.evidenceId`, `supply.attestationDigest`,
  `guard.root`, `receiptDigest(pack.receipt)`) so editing the receipt breaks
  receipt, witness quorum and timestamp; `supplySignature` does not depend on
  the body digest check; a body-tampered supply keeps `supplySignature` true;
  `receiptDigest` is `sha256(canonicalJson(receipt.body))`; signature
  verification uses the raw claimed digest and does not re-derive it from the
  body.
- **Timestamp evidence** is optional and not required by the verifier (the
  fixture proves the path). `genTime` future-check uses `now`; no max-age check
  is applied in the evidence-pack path (matching the TS `verifyReceiptTimestamp`
  call with only `tsaPublicKeyJwk` and `now`).
- **Unknown CLI flags** exit 2 via `argparse`; `--version` is not this tool's
  version flag — pack-version expectation is `--expect-version {1,2}`.
- Key-file parsing and pack JSON parsing are usage-level (exit 2) when the file
  is unreadable or not valid JSON; a readable key file whose JWK is unusable
  produces a verification error (`*-key-invalid`) with `ok: false` (exit 1),
  mirroring the TypeScript options validation.

## Files

| File | Purpose |
| --- | --- |
| `verify_evidence_pack.py` | the stdlib-only verifier + CLI (single file) |
| `test_verify_evidence_pack.py` | stdlib `unittest` suite (92 tests) |
| `README.md` | this document |

Same-author second-language implementation, not a third-party audit. Test-only
keys only. See `omni-receipt/SPEC.md` and the fixture READMEs for the normative
rules and threat model.
