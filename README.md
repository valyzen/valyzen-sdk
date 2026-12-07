# Valyzen SDK

Clients for the [Valyzen Negotiation Gateway](https://www.valyzen.ai): open a negotiation,
exchange offers under a neutral arbiter, and verify the signed receipt **offline**.

| Language | Package | Install |
|---|---|---|
| Python ≥ 3.10 (+ `valyzen` CLI) | [`valyzen`](https://pypi.org/project/valyzen/) | `pip install valyzen` |
| TypeScript / JavaScript (Node ≥ 20, browsers, Deno, Bun) | [`@valyzen/sdk`](https://www.npmjs.com/package/@valyzen/sdk) | `npm install @valyzen/sdk` |

## Five minutes to a signed receipt

1. Get a free test key at **[www.valyzen.ai/keys](https://www.valyzen.ai/keys)** (sign in with Google or email).
2. Run a sample buyer against the shared sandbox store:

   ```sh
   pip install valyzen
   export VALYZEN_API_KEY=vz_pk_test_…
   valyzen try
   ```

   ```text
   Demo Monitor 27" 4K IPS (sandbox)  ·  list $449.00
   Your ceiling: $449.00 (private: it stays in this process and is never sent).

     merchant offers $419.00 with warranty, cable
     arbiter         fair (fairness 1.0000)
     you offer       $399.05 with warranty, cable
     arbiter         unfair to merchant (fairness 1.0944)
                     → corrective round: the offer must move into the fair band
     you offer       $415.25 with warranty, cable
     arbiter         fair (fairness 1.0500)
     arbiter         agreement reached and signed

   Agreed: $415.25 in 0.4s · session 01M443ZBJEYCTQSEFD1VVMDHPD
     ✓ signature         The signature verifies over the canonical signed payload.
     ✓ signed by Valyzen Signed by the Valyzen arbiter (test key …).
     ✓ terms match       final_terms and session_id match what was signed.
     ✓ hash chain        full: 11 envelopes from the signed genesis to the signed agreement, …
     – receipt version   0.2
   Verified offline: signed by the Valyzen arbiter (test key …). TEST MODE: sandbox, not a real purchase.

   Check it in your browser (the receipt stays in the link, never sent to a server):
   https://www.valyzen.ai/verify#r=v1.…
   ```

3. Open the link: the website re-checks the signature in your browser.

## What "verified" means

A receipt carries a detached Ed25519 signature (JWS, RFC 7797) over the RFC 8785 canonical
bytes of the agreed terms and the session's chain binding. Both SDKs check, offline:

* the signature verifies over the signed payload;
* the key that signed is **byte-for-byte a pinned Valyzen arbiter key** (`valyzen/keys.py`,
  `js/src/keys.ts`, both equal to `fixtures/arbiter-keys.json`). A valid signature alone
  proves nothing: anyone can sign a receipt with their own key under any key id;
* a **retired** key counts only for receipts signed before it retired. The keys of the old
  Production account were retired on 2026-11-25, when production moved accounts and got new
  keys. Whenever the signed payload carries `agreed_at`, a receipt signed at or after the
  retirement fails, whatever its version says. A v0.2 receipt (or one of an unknown version)
  that signs no `agreed_at` fails. Only a 0.1 receipt, which signs no time, still passes,
  with a note saying so;
* the key is a **live** key. Sandbox receipts are signed with test keys that anyone can use,
  so they only count when you ask for them (`allow_test=True`, `{ allowTest: true }`,
  `valyzen verify --allow-test`);
* the receipt's `final_terms` and `session_id` are what was signed. Act on `signed_terms`
  (`signedTerms`), never on unsigned fields;
* with the session log (`log=…`, `{ log }`, `valyzen verify --log`), the receipt v0.2
  verifier rules. Every envelope links to the one before it (`prev_hash`). The envelope
  before the last is the signed chain head. The last is the `session.agree` the arbiter
  signed: its terms, metadata, signature, sender, session and, for v0.2, its message id,
  timestamp and next step.
  * **Full** (the default): the log starts at the signed genesis `session.open` and holds
    exactly the signed number of envelopes, so no rounds were dropped.
  * **Partial** (`partial=True`, `{ partial: true }`, `--partial`): a tail export that ends in
    the signed agreement and is no longer than the signed chain. The result says
    "partial: the last N of M envelopes".
  * A **0.1 receipt** signs neither the start nor the length of its chain, so it passes only
    as a partial export ("tail only"); full mode fails and says so.
  * Only signed values are compared. The receipt's top-level `chain` is not signed and is
    never used as evidence.

Only `ok` / `result.ok` means all of that held. `status == "valid"` is the signature alone.
`receipt_version` (`receiptVersion`) says which receipt version was signed. Verification never
raises or throws: input it cannot read at all gives `ok` false with one `receipt` check.

Both SDKs read JSON the same strict way, so they give the same verdict on every input
(`fixtures/attacks.json.gz` and `fixtures/canonical.json.gz` are checked by both suites).
Signatures and headers must be strict base64url, and headers strict UTF-8 JSON (no NaN). Text
with lone surrogates, nesting deeper than 256, and numbers beyond ±(2^53 − 1) are refused.
After `JSON.parse`, JavaScript cannot tell 9007199254740993 (an integer that lost a digit) from
1e308, so both SDKs refuse any number of that size. Receipts carry money as integer minor
units, so no real receipt comes near the limit.

**Settlement is not signed.** `hosted.settlement` (and `hosted.handoff`) are what the merchant
reported after the agreement, outside the signature. The SDKs return the settlement as
`settlement = {signed: False, evidence: "merchant_reported", data: …}`, and it never changes
`ok`. Settlements deeper than 32 levels or larger than 10,000 values are reported as "present,
too large or deep to show" instead of being copied. The CLI prints the settlement as
"settlement merchant-reported, not covered by the signature". Control, format (zero-width,
bidi, BOM, tag) and line or paragraph separator characters in any receipt text are escaped.

## Your limit stays yours

On the SDK path the buyer's ceiling never leaves your process: `valyzen try` and
`valyzen.buyer.Ceiling` only ever send offers, never the limit. (On the MCP path the
gateway holds the buyer's commitment for you: `buyer_commitment_by: gateway` on the receipt.)

## Repository

| Path | |
|---|---|
| `python/` | PyPI `valyzen`: client, buyer, offline verifier, CLI |
| `js/` | npm `@valyzen/sdk`: zero-dependency client and offline verifier |
| `fixtures/` | real and forged receipts, v0.2 receipt and log pairs, and `cases.json`: the verdicts both test suites must agree on |

Status: 0.2.0, against the production gateway (api.valyzen.ai) and its sandbox store.

Contract tests against a live sandbox are opt-in: `VALYZEN_API_KEY=… uv run pytest -m contract`.
Releases publish from `.github/workflows/release.yml` through trusted publishing (GitHub OIDC),
with an owner's approval per registry. No registry tokens exist in this repository.

## License

Apache-2.0. See [LICENSE](LICENSE).
