"""Mint fixtures/canonical.json.gz: a differential set for RFC 8785 canonicalisation.

Random JSON values (the independent verifier's fuzz generator, plus the edges both
SDKs must refuse alike: integers and floats beyond 2^53 - 1, lone surrogates,
nesting deeper than 256). Each case stores the JSON text and the Python SDK's
canonical bytes, or null when it refuses. python/tests/test_attacks.py and
js/test/attacks.test.ts both check every case.

    uv run --project python python fixtures/mint_canonical.py
"""

from __future__ import annotations

import gzip
import json
import random
import struct
from pathlib import Path

import rfc8785

from valyzen.receipt import canonical_bytes

random.seed(7)


def rfloat() -> float:
    while True:
        f = struct.unpack("<d", struct.pack("<Q", random.getrandbits(64)))[0]
        if f == f and f not in (float("inf"), float("-inf")):
            return f


POOL = [chr(c) for c in list(range(0, 0x80)) + [0x85, 0xA0, 0x2028, 0x2029, 0xFEFF, 0xFFFF]]
POOL += ["\U0001f600", "\U0010ffff", "\xe9", "́", "\ud800", "\udfff"]


def rstr() -> str:
    return "".join(random.choice(POOL) for _ in range(random.randint(0, 6)))


EDGES = [0, -0.0, 1, -1, 2**53 - 1, -(2**53 - 1), 2**53, -(2**53), 2**53 + 1, 2**64,
         1e21, 1e-7, 5e-324, 123456789012345680000.0, 0.1, 1e300, 9007199254740991.0,
         9007199254740992.0, 1.7976931348623157e308]


def rval(d: int = 0) -> object:
    k = random.randint(0, 7 if d < 3 else 4)
    if k == 0:
        f = rfloat()
        return f if random.random() < 0.5 else f / 2**1000  # plenty of small floats too
    if k == 1:
        return random.choice(EDGES)
    if k == 2:
        return rstr()
    if k == 3:
        return random.choice([True, False, None])
    if k == 4:
        return random.randint(-(2**53) + 1, 2**53 - 1)
    if k in (5, 6):
        return {rstr(): rval(d + 1) for _ in range(random.randint(0, 4))}
    return [rval(d + 1) for _ in range(random.randint(0, 4))]


def deep(n: int) -> str:
    return "[" * n + "]" * n


cases = []
for i in range(3000):
    text = json.dumps(rval())
    cases.append(text)
cases += [deep(256), deep(257), deep(5000), '{"a":' + deep(300) + "}", '"\\ud800"', '{"\\udc00":1}']
out = []
for text in cases:
    value = json.loads(text)
    try:
        canon: str | None = canonical_bytes(value).decode("utf-8")
    except (rfc8785.CanonicalizationError, RecursionError):
        canon = None
    out.append({"text": text, "canon": canon})
path = Path(__file__).resolve().parent / "canonical.json.gz"
path.write_bytes(gzip.compress(json.dumps(out).encode(), mtime=0))
print(len(out), "cases,", sum(c["canon"] is None for c in out), "refused ->", path)
