# Changelog

## 0.2.0 (2026-12-06)

### Changed

- **Pinned keys (FR-SDK-001).** Production moved AWS accounts on 2026-11-25 and its signing
  keys were re-created. The new keys are pinned: live `ed25519-28dbcfef3eb77202` and test
  `ed25519-779a790e0b53210b`. The old Production-account keys (`ed25519-28860223a6941457`,
  `ed25519-0190292b036517a6`) stay pinned with `retired_at` / `retiredAt`
  `2026-11-25T00:00:00Z`. A receipt v0.2 whose signed `agreed_at` is at or after its key's
  retirement fails the signer check. A 0.1 receipt on a retired key passes, with a note that
  its signing time is not signed. 0.1.0 does not pin the new prod keys, so it refuses every
  receipt the production gateway signs today.
- **Receipt v0.2 chain verification (FR-SDK-002).** With a log, the chain check now applies the
  v0.2 verifier rules: links, the signed chain head, the signed `session.agree`, and in full
  mode (the default) the signed genesis and length. A log with its first rounds dropped no
  longer passes. New `partial` option (`verify_receipt(..., partial=True)`,
  `{ partial: true }`, `valyzen verify --partial`) for tail exports. 0.1 receipts pass only
  as a partial export. The unsigned top-level `receipt.chain` is no longer compared. Results
  gain `receipt_version` / `receiptVersion` and `notes`, which include "merchant verified;
  the buyer set no private limit" when the gateway held the buyer's commitment.
- **Settlement is merchant evidence (FR-SDK-003).** Results gain `settlement`:
  `{signed: false, evidence: "merchant_reported", data}` or null. It never affects `ok`.
- **CLI (FR-SDK-004).** `valyzen try` fetches the session log after the agreement and verifies
  the whole chain. `--save FILE` also writes `FILE.log.json`. `valyzen verify --partial` is
  new. Output shows the receipt version, notes and settlement, and escapes terminal control
  characters from receipts and the gateway.
- **Strict, identical parsing in both SDKs** (from the independent verifier's attack list):
  - Retired keys are checked against any signed `agreed_at`, whatever the version. A v0.2
    receipt, or one of an unknown version, that signs no `agreed_at` fails on a retired key.
  - Signatures and protected headers must be strict base64url (Python used to skip junk
    characters). Headers must be strict UTF-8 JSON: NaN and Infinity are refused.
  - `session_id` is compared as a string, by type. `chain_length` may be any integral
    number (`12.0` has the same canonical bytes as `12`).
  - RFC 3339 times take ASCII digits only.
  - `canonicalize` / `canonical_bytes` refuse NaN, ±Infinity, BigInt, lone surrogates,
    nesting deeper than 256, and every number beyond ±(2^53 − 1). The last rule is stricter
    than Python's rfc8785, which allows large floats. It has to be: after `JSON.parse`,
    JavaScript cannot tell those floats from integers that lost precision.
  - Verification never raises or throws. Unreadable input gives `ok` false with a `receipt`
    check. Settlement is copied within bounds (32 deep, 10,000 values, 100,000 characters),
    otherwise reported as "present, too large or deep to show".
  - The CLI also escapes Unicode format characters (Cf) and line/paragraph separators, and
    never prints a traceback.

## 0.1.0 (2026-10-05)

First release on PyPI (`valyzen`) and npm (`@valyzen/sdk`).
