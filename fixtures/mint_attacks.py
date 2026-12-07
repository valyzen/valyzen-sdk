"""Mint the adversarial verifier's attack cases into fixtures/attacks.json.gz.

Ported from the independent verifier's reproducers (2026-12-05). Each case keeps
its receipt and log as TEXT, so literal tricks (12.0, 9007199254740993, a lone
surrogate, NaN in a header) reach each SDK's own JSON parser unchanged. Every
run signs with freshly generated throwaway keys; no private key is stored, only
the public x in each case's ``trusted`` map.

    uv run --project python python fixtures/mint_attacks.py

python/tests/test_attacks.py and js/test/attacks.test.ts run every case and
check ``expect_ok`` (both suites must agree with it, so with each other).
"""

from __future__ import annotations

import base64
import copy
import gzip
import json
from pathlib import Path

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

WT = Path(__file__).resolve().parent
CASES: dict[str, dict] = {}

KEY = Ed25519PrivateKey.generate()
OTHER = Ed25519PrivateKey.generate()
KID = "attacker-kid"


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


X = b64u(KEY.public_key().public_bytes_raw())
OX = b64u(OTHER.public_key().public_bytes_raw())


def sign(receipt, log=None, *, kid=KID, key=KEY, header=None, payload_bytes=None, x=None):
    header = header or {"alg": "EdDSA", "b64": False, "crit": ["b64"], "kid": kid}
    protected = header if isinstance(header, str) else b64u(rfc8785.dumps(header))
    pb = payload_bytes if payload_bytes is not None else rfc8785.dumps(receipt["signed_payload"])
    sig = key.sign(protected.encode() + b"." + pb)
    receipt["artifact"] = {"protected": protected, "signature": b64u(sig)}
    receipt["jwks"] = {
        "keys": [
            {"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": x or b64u(key.public_key().public_bytes_raw())}
        ]
    }
    if log is not None:
        agree = log[-1]["payload"]
        agree["session_metadata"] = copy.deepcopy(receipt["signed_payload"]["session"])
        agree["agreement_artifact"] = copy.deepcopy(receipt["artifact"])


def base():
    r = json.loads((WT / "v02/sandbox-receipt.json").read_text())
    l = json.loads((WT / "v02/sandbox-log.json").read_text())
    return r, l


def emit(name, receipt, log=None, *, expect_ok, allow_test=False, partial=False, mode="live",
         retired_at=None, receipt_text=None, log_text=None, trusted=None):
    assert expect_ok in (True, False), name
    trusted = trusted or {KID: {"x": X, "label": "attacker-as-arbiter", "mode": mode, "retired_at": retired_at}}
    case = {
        "receipt_text": receipt_text if receipt_text is not None else json.dumps(receipt, ensure_ascii=False),
        "expect_ok": expect_ok,
        "allow_test": allow_test,
        "partial": partial,
        "trusted": trusted,
    }
    if log is not None or log_text is not None:
        case["log_text"] = log_text if log_text is not None else json.dumps(log, ensure_ascii=False)
    CASES[name] = case


def fresh(**session_over):
    r, l = base()
    for k, v in session_over.items():
        if v is None:
            r["signed_payload"]["session"].pop(k, None)
        else:
            r["signed_payload"]["session"][k] = v
    return r, l


# --- baselines
r, l = fresh(); sign(r, l); emit("00-baseline-full", r, l, expect_ok=True)
r, l = fresh(); sign(r, l); emit("01-baseline-nolog", r, None, expect_ok=True)
r, l = fresh(); sign(r, l); emit("02-test-key-no-allow", r, l, expect_ok=False, mode="test")
r, l = fresh(); sign(r, l); emit("03-test-key-allow", r, l, expect_ok=True, mode="test", allow_test=True)

# --- chain cuts / edits
r, l = fresh(); sign(r, l); emit("10-cut-genesis-full", r, l[1:], expect_ok=False)
r, l = fresh(); sign(r, l); emit("11-cut-genesis-partial", r, l[1:], expect_ok=True, partial=True)
r, l = fresh(); sign(r, l); emit("12-drop-middle", r, l[:5] + l[6:], expect_ok=False)
r, l = fresh(); sign(r, l); emit("13-dup-agree", r, l + [l[-1]], expect_ok=False)
r, l = fresh(); sign(r, l); emit("14-dup-genesis", r, [l[0]] + l, expect_ok=False)
r, l = fresh(); sign(r, l); emit("15-swap-two", r, l[:3] + [l[4], l[3]] + l[5:], expect_ok=False)
r, l = fresh(); sign(r, l); emit("16-only-agree", r, l[-1:], expect_ok=False, partial=True)
r, l = fresh(); sign(r, l); emit("17-unsigned-chain-edit", dict(r, chain={"head": "x", "length": 1}), l, expect_ok=True)
# signed chain_length smaller than log: partial must refuse the longer log
r, l = fresh(chain_length=11); sign(r, l); emit("18-partial-log-longer", r, l, expect_ok=False, partial=True)
r, l = fresh(chain_length=11); sign(r, l); emit("19-full-log-longer", r, l, expect_ok=False)
# re-encode signed chain_length 12 -> 12.0 (canonical bytes unchanged, so signature still holds)
r, l = fresh(); sign(r, l)
txt = json.dumps(r).replace('"chain_length": 12', '"chain_length": 12.0')
ltxt = json.dumps(l).replace('"chain_length": 12', '"chain_length": 12.0')
assert txt != json.dumps(r)
emit("20-chain-length-float-reencoded", None, l, expect_ok=True, receipt_text=txt, log_text=ltxt)

# --- agree envelope forgeries (each field)
def agree_edit(name, fn):
    r, l = fresh(); sign(r, l); fn(l[-1]); emit(name, r, l, expect_ok=False)

agree_edit("30-agree-timestamp", lambda a: a.__setitem__("timestamp", "2026-12-06T02:06:57Z"))
agree_edit("31-agree-message-id", lambda a: a.__setitem__("message_id", "X"))
agree_edit("32-agree-next-step", lambda a: a["payload"].__setitem__("next_step", {"protocol": "evil"}))
agree_edit("33-agree-sender-role", lambda a: a["sender"].__setitem__("role", "merchant"))
agree_edit("34-agree-sender-agent", lambda a: a["sender"].__setitem__("agent_id", "evil"))
agree_edit("35-agree-session", lambda a: a.__setitem__("session_id", "evil"))
agree_edit("36-agree-terms", lambda a: a["payload"]["final_terms"]["price"].__setitem__("amount_minor", 1))
agree_edit("37-agree-meta", lambda a: a["payload"]["session_metadata"].__setitem__("x", 1))
agree_edit("38-agree-artifact", lambda a: a["payload"]["agreement_artifact"].__setitem__("signature", "AA"))
agree_edit("39-agree-type", lambda a: a.__setitem__("type", "session.close"))
agree_edit("40-agree-prev", lambda a: a.__setitem__("prev_hash", "sha256:00"))
agree_edit("41-agree-sender-agent-int-vs-str", lambda a: a["sender"].__setitem__("agent_id", ["arbiter.valyzen.ai"]))
# extra unsigned field in agree: not covered by the rules (informational)
r, l = fresh(); sign(r, l); l[-1]["payload"]["note"] = "price is actually $1"; emit("42-agree-extra-field", r, l, expect_ok=True)

# --- unsigned top-level steering
r, l = fresh(); sign(r, l); r["final_terms"]["price"]["amount_minor"] = 1; emit("50-top-terms-edit", r, l, expect_ok=False)
r, l = fresh(); sign(r, l); r["session_id"] = "other"; emit("51-top-session-edit", r, l, expect_ok=False)
r, l = fresh(); sign(r, l); r["receipt_version"] = "0.1"; r["mode"] = "live"; emit("52-top-version-edit", r, l, expect_ok=True)
r, l = fresh(); sign(r, l); r["hosted"]["settlement"] = {"status": "paid\x1b[2J\x1b]0;pwned\x07", "amount": 1}
emit("53-settlement-ctrl", r, l, expect_ok=True)

# --- keys / header
r, l = fresh(); sign(r, l); r["jwks"]["keys"].append(dict(r["jwks"]["keys"][0])); emit("60-dup-kid-same", r, l, expect_ok=False)
r, l = fresh(); sign(r, l, key=OTHER); emit("61-pinned-kid-other-x", r, l, expect_ok=False)
r, l = fresh(); sign(r, l); r["jwks"]["keys"].insert(0, {"kty": "OKP", "crv": "Ed25519", "kid": "other", "x": OX}); emit("62-extra-unrelated-key", r, l, expect_ok=True)
r, l = fresh(); sign(r, l, header={"alg": "none", "b64": False, "crit": ["b64"], "kid": KID}); emit("63-alg-none", r, l, expect_ok=False)
r, l = fresh(); sign(r, l, header={"alg": "HS256", "b64": False, "crit": ["b64"], "kid": KID}); emit("64-alg-hs256", r, l, expect_ok=False)
r, l = fresh(); sign(r, l, header={"alg": "EdDSA", "b64": True, "crit": ["b64"], "kid": KID}); emit("65-b64-true", r, l, expect_ok=False)
r, l = fresh(); sign(r, l, header={"alg": "EdDSA", "b64": False, "kid": KID}); emit("66-no-crit", r, l, expect_ok=False)
r, l = fresh(); sign(r, l, header={"alg": "EdDSA", "b64": False, "crit": ["b64", "exp"], "kid": KID}); emit("67-crit-extra", r, l, expect_ok=False)
r, l = fresh(); sign(r, l, header={"alg": "EdDSA", "b64": 0, "crit": ["b64"], "kid": KID}); emit("68-b64-zero", r, l, expect_ok=False)
# header with duplicate alg keys (both parsers take the last)
hdr = b64u(b'{"alg":"none","alg":"EdDSA","b64":false,"crit":["b64"],"kid":"attacker-kid"}')
r, l = fresh(); sign(r, l, header=hdr); emit("69-header-dup-alg", r, l, expect_ok=True)
# header NaN (Python json accepts NaN, JS JSON.parse refuses)
hdr = b64u(b'{"alg":"EdDSA","b64":false,"crit":["b64"],"kid":"attacker-kid","n":NaN}')
r, l = fresh(); sign(r, l, header=hdr); emit("70-header-nan", r, l, expect_ok=False)
# signature with junk characters (Python base64 decoder skips them)
r, l = fresh(); sign(r, l); r["artifact"]["signature"] = r["artifact"]["signature"][:10] + "." + r["artifact"]["signature"][10:]
emit("71-sig-junk-char", r, None, expect_ok=False)
# header kid differs from jwks kid
r, l = fresh(); sign(r, l); r["jwks"]["keys"][0]["kid"] = "else"; emit("72-kid-mismatch", r, l, expect_ok=False)
# jwk kty mismatch
r, l = fresh(); sign(r, l); r["jwks"]["keys"][0]["crv"] = "X25519"; emit("73-crv-x25519", r, l, expect_ok=False)
# protected header via junk chars in protected string (signature covers raw string)
r, l = fresh(); p = b64u(rfc8785.dumps({"alg": "EdDSA", "b64": False, "crit": ["b64"], "kid": KID}))
sign(r, l, header=p[:5] + "!" + p[5:]); emit("74-protected-junk-char", r, l, expect_ok=False)

# --- retired key boundary
RET = "2026-11-25T00:00:00Z"
for name, at, exp in [
    ("80-retired-at-boundary", "2026-11-25T00:00:00Z", False),
    ("81-retired-minus1ms", "2026-11-24T23:59:59.999Z", True),
    ("82-retired-tz-after", "2026-11-24T23:59:59.999-01:00", False),
    ("83-retired-tz-before", "2026-11-25T00:59:59+01:00", True),
    ("84-retired-boundary-plus-tz", "2026-11-25T01:00:00+01:00", False),
    ("85-retired-unparseable", "yesterday", False),
    ("86-retired-fullwidth-digits", "２０２６-11-24T00:00:00Z", False),
    ("87-retired-arabic-digits", "٢٠٢٦-11-24T00:00:00Z", False),
    ("88-retired-leap-second", "2026-11-24T23:59:60Z", False),
    ("89-retired-7digit-frac", "2026-11-24T23:59:59.9999999Z", True),
    ("90-retired-lower-z", "2026-11-24T00:00:00z", False),
    ("91-retired-offset-2400", "2026-11-24T23:00:00+24:00", False),
    ("92-retired-int", 0, False),
]:
    r, l = fresh(agreed_at=at)
    l[-1]["timestamp"] = at
    sign(r, l)
    emit(name, r, l, expect_ok=exp, retired_at=RET)
# agreed_at only in an unsigned place
r, l = fresh(agreed_at=None); sign(r, l); r["agreed_at"] = "2026-01-01T00:00:00Z"
emit("93-retired-agreed-unsigned-only", r, None, expect_ok=False, retired_at=RET)
# 0.1 receipt under a retired key (no signed time): passes with note per spec
r, l = fresh(receipt_version=None, agreed_at=None); sign(r, l); emit("94-retired-v01-nolog", r, None, expect_ok=True, retired_at=RET)
# version "0.3" with a post-retirement agreed_at: treated as legacy
r, l = fresh(receipt_version="0.3", agreed_at="2026-12-01T00:00:00Z"); sign(r, l)
emit("95-retired-v03-after", r, None, expect_ok=False, retired_at=RET)

# --- canonicalisation / numbers in the SIGNED payload
def signed_literal(name, inject_key, literal, js_bytes_value, expect):
    """Put a raw literal into signed_payload.final_terms[inject_key] and sign the canonical bytes
    computed with js_bytes_value (what JS's canonicalize would produce)."""
    r, l = fresh(); r["signed_payload"]["final_terms"][inject_key] = "__LIT__"
    r["final_terms"][inject_key] = "__LIT__"
    pb = rfc8785.dumps(r["signed_payload"]).replace(b'"__LIT__"', js_bytes_value.encode())
    l[-1]["payload"]["final_terms"][inject_key] = "__LIT__"
    sign(r, l, payload_bytes=pb)
    txt = json.dumps(r, ensure_ascii=False).replace('"__LIT__"', literal)
    ltxt = json.dumps(l, ensure_ascii=False).replace('"__LIT__"', literal)
    emit(name, None, None, expect_ok=expect, receipt_text=txt, log_text=ltxt)

signed_literal("100-bigint-1e21", "big", "1000000000000000000000", "1e+21", False)
signed_literal("101-2pow53plus1", "big", "9007199254740993", "9007199254740992", False)
signed_literal("102-neg-zero-float", "z", "-0.0", "0", True)
signed_literal("103-float-1e-7", "f", "0.0000001", "1e-7", True)
# beyond 2^53 - 1 JSON.parse cannot tell 1e308 from an integer that lost its digits: refused in both SDKs
signed_literal("104-max-double", "f", "1.7976931348623157e308", "1.7976931348623157e+308", False)
signed_literal("105-lone-surrogate", "s", '"\\ud800"', '"\\ud800"', False)
signed_literal("106-u2028", "s", '"a\\u2028b"', '"a b"', True)
signed_literal("107-del", "s", '"a\\u007fb"', '"a\x7fb"', True)
signed_literal("108-nonbmp-key-order", "o", '{"\\uffff":1,"\\ud83d\\ude00":2}', '{"😀":2,"￿":1}', True)
signed_literal("109-5e-324", "f", "5e-324", "5e-324", True)

# --- exceptions: deep nesting in unsigned fields
DEEP = 600
deep = "[" * DEEP + "]" * DEEP
r, l = fresh(); sign(r, l)
txt = json.dumps(r).replace('"settlement": null', '"settlement": ' + deep)
emit("110-deep-settlement", None, l, expect_ok=True, receipt_text=txt)
r, l = fresh(); sign(r, l)
txt = json.dumps(r).replace('"rules":', '"final_terms_extra": 0, "rules":')
r2 = json.loads(txt); r2["final_terms"]["deep"] = "__D__"
emit("111-deep-top-terms", None, l, expect_ok=False, receipt_text=json.dumps(r2).replace('"__D__"', deep))
r, l = fresh(); sign(r, l); r["signed_payload"]["junk"] = "__D__"
emit("112-deep-signed-payload", None, l, expect_ok=False, receipt_text=json.dumps(r).replace('"__D__"', deep))
r, l = fresh(); sign(r, l); r["hosted"]["handoff"] = "__D__"
emit("113-deep-handoff", None, l, expect_ok=True, receipt_text=json.dumps(r).replace('"__D__"', deep))
# lone surrogate in unsigned top-level final_terms
r, l = fresh(); sign(r, l); r["final_terms"]["s"] = "__S__"
emit("114-lone-surrogate-top-terms", None, l, expect_ok=False, receipt_text=json.dumps(r).replace('"__S__"', '"\\udc00"'))
# lone surrogate in a log envelope
r, l = fresh(); sign(r, l); l[3]["x"] = "__S__"
emit("115-lone-surrogate-log", r, None, expect_ok=False, log_text=json.dumps(l).replace('"__S__"', '"\\udc00"'))
# session_id type confusion (signed 1, receipt true)
r, l = fresh(session_id=1); r["session_id"] = True; l[-1]["session_id"] = 1; sign(r, l)
emit("116-session-id-true-vs-1", r, l, expect_ok=False)
# log entries non-dict
r, l = fresh(); sign(r, l); emit("117-log-has-null", r, l[:-1] + [None, l[-1]], expect_ok=False)
# jwks keys not a list / jwk x empty
r, l = fresh(); sign(r, l); r["jwks"]["keys"][0]["x"] = ""; emit("118-jwk-x-empty", r, l, expect_ok=False)
r, l = fresh(); sign(r, l); r["signed_payload"]["session"] = "str"; emit("119-session-not-dict", r, l, expect_ok=False)
r, l = fresh(); sign(r, l); r["jwks"] = {"keys": [None, 1, "x", r["jwks"]["keys"][0]]}; emit("120-jwks-junk-entries", r, l, expect_ok=True)


# --- from the second reproducer batch
r, l = fresh(receipt_version=None, agreed_at="2026-12-01T00:00:00Z"); sign(r, l)
emit("96-retired-nover-signed-after", r, None, expect_ok=False, retired_at="2026-11-25T00:00:00Z")
r, l = fresh(receipt_version=None, agreed_at="2026-12-01T00:00:00Z"); l[-1]["timestamp"]="x"; sign(r, l)
emit("97-retired-nover-signed-after-partial", r, l, expect_ok=False, partial=True, retired_at="2026-11-25T00:00:00Z")


# --- junk characters inside a signature (Python's base64 decoder used to skip them)
for junk in ["....", "!!!!", "\n\n\n\n", " ", "\t", "$"]:
    r, l = fresh(); sign(r, l)
    s = r["artifact"]["signature"]
    r["artifact"]["signature"] = s[:10] + junk + s[10:]
    emit(f"sigjunk-{len(junk)}-{ord(junk[0])}", r, None, expect_ok=False)

# --- a 0.2 receipt that does not sign agreed_at, and an unknown version, on a retired key
r, l = fresh(agreed_at=None); sign(r, l)
emit("98-retired-v02-no-agreed-at", r, None, expect_ok=False, retired_at="2026-11-25T00:00:00Z")
r, l = fresh(receipt_version="0.3", agreed_at=None); sign(r, l)
emit("99-retired-v03-no-agreed-at", r, None, expect_ok=False, retired_at="2026-11-25T00:00:00Z")
r, l = fresh(receipt_version="0.1", agreed_at="2026-11-01T00:00:00Z"); sign(r, l)
emit("99b-retired-v01-signed-before", r, None, expect_ok=True, retired_at="2026-11-25T00:00:00Z")

# --- chain_length as an integral number in other spellings
for name, literal, exp in [("21-chain-length-1.2e1", "1.2e1", True), ("22-chain-length-12.5", "12.5", False)]:
    r, l = fresh(); sign(r, l, payload_bytes=None)
    if exp:
        txt = json.dumps(r).replace('"chain_length": 12', '"chain_length": ' + literal)
        emit(name, None, l, expect_ok=True, receipt_text=txt)
    else:
        r["signed_payload"]["session"]["chain_length"] = 12.5
        sign(r, l)
        emit(name, r, l, expect_ok=False)
r, l = fresh(chain_length=True); sign(r, l); emit("23-chain-length-bool", r, l, expect_ok=False)
r, l = fresh(chain_length=-1); sign(r, l); emit("24-chain-length-negative", r, l, expect_ok=False, partial=True)

out = WT / "attacks.json.gz"
blob = json.dumps({"cases": CASES}, ensure_ascii=False, sort_keys=True).encode()
out.write_bytes(gzip.compress(blob, mtime=0))
print(len(CASES), "cases ->", out, len(out.read_bytes()), "bytes")
