/**
 * Offline receipt verification. Never contacts the gateway.
 *
 * `artifact` is a detached Ed25519 JWS (RFC 7797, b64 false) over the RFC 8785
 * canonical bytes of `signed_payload`; `jwks` carries the key by kid. Checks:
 * header · key · signature · signer (a pinned Valyzen key; a retired key only for
 * receipts whose SIGNED v0.2 agreed_at is before its retirement) · mode (test keys
 * only with allowTest) · terms · chain (with the session log: the receipt v0.2
 * verifier rules, FR-SDK-002, a port of valyzen-gateway `verify_chain_v02`:
 * links, the signed chain head, the signed session.agree byte for byte, and in
 * full mode, the default, the signed genesis and length; `{ partial: true }`
 * accepts a tail and says so; a 0.1 receipt passes only as a partial export).
 * Act on `ok` and `signedTerms`, never on `status` alone: a forger's own key
 * produces a valid signature too. Only signed values are compared: the
 * top-level `chain` is not signed, and `hosted.settlement` is reported as
 * merchant evidence that never changes `ok` (FR-SDK-003).
 */
import { ARBITER_KEYS, signerOf, type ArbiterKey, type Signer } from './keys.js'

type Json = Record<string, unknown>

export interface Jwk {
  kty: string
  crv?: string
  x?: string
  kid?: string
  alg?: string
  use?: string
}

export interface Terms {
  price: { amount_minor: number; currency: string }
  inclusions?: { kind: string; value: string }[]
  expiry?: string
}

export interface Receipt extends Json {
  session_id: string
  state: string
  final_terms?: Terms | null
  arbiter?: { agent_id: string; relationship: string }
  chain?: { head: string; length: number; retention_days?: number }
  artifact?: { protected: string; signature: string } | null
  signed_payload?: { final_terms: Terms; session: Json } | null
  jwks?: { keys: Jwk[] }
  mode?: string
  /** The gateway's report (settlement, hand-off, …): not covered by the signature. */
  hosted?: Json | null
}

export interface Check {
  id: 'receipt' | 'header' | 'key' | 'signature' | 'signer' | 'mode' | 'terms' | 'chain'
  ok: boolean
  detail: string
  skipped?: boolean
}

export interface VerifyResult {
  /** True only for a pinned Valyzen signature over terms that match (and, given a log, a chain that holds). */
  ok: boolean
  /** The signature alone: `valid` says nothing about who signed. */
  status: 'valid' | 'invalid' | 'unverifiable' | 'unsigned'
  kid: string | null
  signer: Signer
  /** The terms the arbiter signed: the only terms to act on. */
  signedTerms: Terms | null
  checks: Check[]
  /** Information that never changes `ok` (a retired key on a 0.1 receipt, …). */
  notes: string[]
  /** `signed_payload.session.receipt_version` ('0.1' when absent); null when unsigned. */
  receiptVersion: string | null
  /** `hosted.settlement` as merchant evidence, never proof; null when absent. */
  settlement: Settlement | null
}

/** A settlement the merchant reported: outside the signature, so data, not proof. */
export interface Settlement {
  signed: false
  evidence: 'merchant_reported'
  /** The raw fields, copied within bounds; null when too large or deep to copy. */
  data: unknown
  /** 'present, too large or deep to show' when `data` is null for that reason. */
  shown?: string
}

export interface VerifyOptions {
  /** The session log (envelopes) to check the hash chain. */
  log?: Json[]
  /** Keys to trust instead of Valyzen's pinned arbiter keys. */
  trustedKeys?: ReadonlyMap<string, ArbiterKey>
  /**
   * Accept test-mode (sandbox) receipts. Off by default: anyone with a free
   * test key can make one, so they prove nothing to a third party.
   */
  allowTest?: boolean
  /**
   * Accept a contiguous tail of the log that ends in the signed agreement
   * (FR-SDK-002 rule 7). Off by default: the chain must run from the signed
   * genesis and hold exactly the signed number of envelopes.
   */
  partial?: boolean
  subtle?: SubtleCrypto
}

const RECEIPT_VERSION = '0.2'
const LEGACY_RECEIPT_VERSION = '0.1'
const NO_BUYER_LIMIT = 'merchant verified; the buyer set no private limit'


const isRecord = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v)

/** Deepest nesting either SDK canonicalises (the same explicit bound as Python's MAX_DEPTH). */
export const MAX_DEPTH = 256
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/

function canonicalString(s: string): string {
  if (LONE_SURROGATE.test(s)) throw new TypeError('not canonicalisable: lone surrogate')
  return JSON.stringify(s)
}

/**
 * RFC 8785 canonical JSON, with the same refusals as the Python SDK's
 * canonical_bytes: NaN, ±Infinity, BigInt, lone surrogates, nesting deeper than
 * MAX_DEPTH, and any number whose magnitude exceeds 2^53 − 1. (Python's rfc8785
 * refuses integers beyond that; after JSON.parse, 9007199254740993, an integer
 * that lost a digit, cannot be told from 1e308, so both SDKs refuse both.)
 */
export function canonicalize(value: unknown, depth = 0): string {
  if (depth > MAX_DEPTH) throw new TypeError(`not canonicalisable: nested deeper than ${MAX_DEPTH}`)
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || Math.abs(value) > Number.MAX_SAFE_INTEGER) {
      throw new TypeError('not canonicalisable: number beyond 2^53 - 1 or not finite')
    }
    return JSON.stringify(value)
  }
  if (typeof value === 'bigint') throw new TypeError('not canonicalisable: BigInt')
  if (typeof value === 'string') return canonicalString(value)
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null'
  if (Array.isArray(value)) return `[${value.map((v) => canonicalize(v, depth + 1)).join(',')}]`
  const obj = value as Json
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort()
  return `{${keys.map((k) => `${canonicalString(k)}:${canonicalize(obj[k], depth + 1)}`).join(',')}}`
}

function fromBase64Url(s: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('not base64url')
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)
  const bin = atob(b64)
  const out = new Uint8Array(new ArrayBuffer(bin.length))
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function toHex(bytes: ArrayBuffer): string {
  return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, '0')).join('')
}

/** `sha256:<hex>` over the canonical bytes: the form the chain uses. */
export async function commit(value: unknown, subtle: SubtleCrypto = globalThis.crypto.subtle): Promise<string> {
  return `sha256:${toHex(await subtle.digest('SHA-256', new TextEncoder().encode(canonicalize(value))))}`
}

function decodeHeader(protectedB64u: string): Json | null {
  try {
    // fatal + ignoreBOM: invalid UTF-8 or a BOM is refused, as Python's strict decode does.
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(fromBase64Url(protectedB64u))
    const parsed = JSON.parse(text)
    return isRecord(parsed) ? parsed : null
  } catch {
    return null
  }
}

const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})$/

/** A strict RFC 3339 timestamp as epoch microseconds, or null (same rules as the Python SDK). */
function parseTime(value: unknown): number | null {
  if (typeof value !== 'string') return null
  const m = RFC3339.exec(value)
  if (!m) return null
  const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number) as [number, number, number, number, number, number]
  if (year < 100) return null // Date.UTC maps 0–99 to 1900–1999
  const days = new Date(Date.UTC(year, month, 0)).getUTCDate()
  if (month < 1 || month > 12 || day < 1 || day > days || hour > 23 || minute > 59 || second > 59) return null
  const zone = m[8]!
  let offset = 0
  if (zone !== 'Z') {
    const oh = Number(zone.slice(1, 3))
    const om = Number(zone.slice(4, 6))
    if (oh > 23 || om > 59) return null
    offset = (zone[0] === '-' ? -1 : 1) * (oh * 60 + om)
  }
  const micro = m[7] ? Number((m[7].slice(1) + '000000').slice(0, 6)) : 0
  const utc = Date.UTC(year, month - 1, day, hour, minute, second)
  return (utc - offset * 60_000) * 1000 + micro
}

function signerCheck(signer: Signer, kid: string, session: Json, notes: string[]): Check {
  if (signer.kind !== 'arbiter') {
    return {
      id: 'signer',
      ok: false,
      detail: `Key ${kid} is not a Valyzen arbiter key: the signature proves only that whoever made this receipt signed it.`,
    }
  }
  const who = `Signed by ${signer.label} (${signer.mode} key ${kid})`
  const retiredAt = signer.retiredAt
  if (retiredAt === undefined) return { id: 'signer', ok: true, detail: `${who}.` }
  const version = session.receipt_version
  if (!hasOwn(session, 'agreed_at')) {
    if (version === RECEIPT_VERSION) {
      return { id: 'signer', ok: false, detail: `Key ${kid} is retired since ${retiredAt}, and a 0.2 receipt must sign agreed_at; this one does not.` }
    }
    if (version !== undefined && version !== null && version !== LEGACY_RECEIPT_VERSION) {
      return {
        id: 'signer',
        ok: false,
        detail: `Key ${kid} is retired since ${retiredAt}, and this receipt (version ${JSON.stringify(version)}) signs no signing time to show it was signed before that.`,
      }
    }
    notes.push(
      `Key ${kid} is retired since ${retiredAt}; this 0.1 receipt's signing time is not signed, so nothing shows it was signed before the retirement.`,
    )
    return { id: 'signer', ok: true, detail: `${who}; the key is retired since ${retiredAt}, and this 0.1 receipt's signing time is not signed.` }
  }
  const agreedAt = session.agreed_at
  const agreed = parseTime(agreedAt)
  const retired = parseTime(retiredAt)
  if (agreed === null || retired === null) {
    return {
      id: 'signer',
      ok: false,
      detail: `Key ${kid} is retired since ${retiredAt}, and the receipt has no valid signed signing time (agreed_at) to show it was signed before that.`,
    }
  }
  if (agreed >= retired) {
    return {
      id: 'signer',
      ok: false,
      detail: `Key ${kid} was retired at ${retiredAt}, but the receipt was signed at ${String(agreedAt)} (signed agreed_at): a retired key no longer signs.`,
    }
  }
  return { id: 'signer', ok: true, detail: `${who}, at ${String(agreedAt)} (signed), before the key was retired at ${retiredAt}.` }
}

/**
 * Verify a receipt (and its session log, if given) offline. Never throws: input it
 * cannot read at all gives `ok: false` with a single `receipt` check.
 */
export async function verifyReceipt(receipt: Receipt, options: VerifyOptions = {}): Promise<VerifyResult> {
  try {
    return await verify(receipt, options)
  } catch (e) {
    const name = e instanceof Error ? e.name : typeof e
    return {
      ok: false,
      status: 'unverifiable',
      kid: null,
      signer: { kind: 'unknown' },
      signedTerms: null,
      checks: [{ id: 'receipt', ok: false, detail: `The receipt is malformed: the verifier could not read it (${name}).` }],
      notes: [],
      receiptVersion: null,
      settlement: null,
    }
  }
}

async function verify(receipt: Receipt, options: VerifyOptions): Promise<VerifyResult> {
  const subtle = options.subtle ?? globalThis.crypto?.subtle
  const checks: Check[] = []
  let status: VerifyResult['status'] = 'unsigned'
  let kid: string | null = null
  let sigOk = false
  let signer: Signer = { kind: 'unknown' }
  let signedTerms: Terms | null = null
  const notes: string[] = []
  const artifact = receipt.artifact
  const payload = receipt.signed_payload
  const session: Json = isRecord(payload) && isRecord(payload.session) ? payload.session : {}
  const receiptVersion = isRecord(payload) ? (typeof session.receipt_version === 'string' ? session.receipt_version : '0.1') : null

  if (!subtle) {
    checks.push({ id: 'signature', ok: false, detail: 'No Web Crypto in this runtime; nothing can be checked.' })
    return { ok: false, status: 'unverifiable', kid, signer, signedTerms, checks, notes, receiptVersion, settlement: null }
  }

  if (!isRecord(artifact) || !isRecord(payload)) {
    const agreed = receipt.state === 'agreed'
    const why = agreed
      ? 'the receipt says agreed but carries no signed artifact'
      : 'no agreement was signed; the session closed without one'
    checks.push({ id: 'header', ok: false, skipped: !agreed, detail: why })
    checks.push({ id: 'signature', ok: false, skipped: !agreed, detail: 'nothing to verify' })
    if (agreed) status = 'unverifiable'
  } else {
    const header = typeof artifact.protected === 'string' ? decodeHeader(artifact.protected) : null
    kid = header && typeof header.kid === 'string' ? header.kid : null
    const headerOk =
      header !== null &&
      header.alg === 'EdDSA' &&
      header.b64 === false &&
      Array.isArray(header.crit) &&
      header.crit.length === 1 &&
      header.crit[0] === 'b64' &&
      kid !== null
    checks.push({
      id: 'header',
      ok: headerOk,
      detail: headerOk ? `EdDSA, detached payload, key ${kid}.` : 'The protected header is not an EdDSA detached JWS with a kid.',
    })
    if (!headerOk) {
      status = 'unverifiable'
      checks.push({ id: 'signature', ok: false, detail: 'Cannot verify without a well-formed header.' })
    } else {
      const embedded = (Array.isArray(receipt.jwks?.keys) ? receipt.jwks.keys : []).filter((k) => isRecord(k) && k.kid === kid)
      const jwk = embedded.length === 1 ? embedded[0] : undefined
      const keyOk = Boolean(jwk && jwk.kty === 'OKP' && jwk.crv === 'Ed25519' && typeof jwk.x === 'string')
      checks.push({
        id: 'key',
        ok: keyOk,
        detail: keyOk ? `Ed25519 key ${kid} is embedded in the receipt.` : `No single Ed25519 key with kid ${kid} in the receipt's JWKS.`,
      })
      if (!keyOk || !jwk?.x) {
        status = 'unverifiable'
        checks.push({ id: 'signature', ok: false, detail: 'Cannot verify without the key.' })
      } else {
        try {
          const key = await subtle.importKey('raw', fromBase64Url(jwk.x), { name: 'Ed25519' }, false, ['verify'])
          const input = new TextEncoder().encode(`${artifact.protected}.${canonicalize(payload)}`)
          sigOk = await subtle.verify({ name: 'Ed25519' }, key, fromBase64Url(String(artifact.signature)), input)
        } catch {
          sigOk = false
        }
        status = sigOk ? 'valid' : 'invalid'
        checks.push({
          id: 'signature',
          ok: sigOk,
          detail: sigOk
            ? 'The signature verifies over the canonical signed payload.'
            : 'The signature does not verify: the signed payload, the signature, or the key is not what was signed.',
        })
        signer = signerOf(kid, receipt.jwks, options.trustedKeys ?? ARBITER_KEYS)
        checks.push(signerCheck(signer, kid!, session, notes))
        if (signer.kind === 'arbiter' && signer.mode === 'test') {
          const allowed = options.allowTest === true
          checks.push({
            id: 'mode',
            ok: allowed,
            detail: allowed
              ? 'Test-mode receipt (sandbox): accepted because allowTest is set.'
              : 'Test-mode receipt (sandbox): anyone with a free test key can make one, so it is not accepted as proof. Pass { allowTest: true } to accept it.',
          })
        }
      }
    }

    signedTerms = isRecord(payload.final_terms) ? (payload.final_terms as unknown as Terms) : null
    const termsOk = same(receipt.final_terms ?? null, payload.final_terms ?? null)
    const idOk = typeof session.session_id === 'string' && session.session_id === receipt.session_id
    checks.push({
      id: 'terms',
      ok: termsOk && idOk,
      detail:
        termsOk && idOk
          ? 'final_terms and session_id match what was signed.'
          : !termsOk
            ? "The receipt's final_terms differ from the signed terms."
            : 'The signed session id differs from the receipt.',
    })
  }

  if (options.log === undefined || options.log === null) {
    const length = signedLength(session.chain_length)
    checks.push({
      id: 'chain',
      ok: false,
      skipped: true,
      detail:
        receiptVersion === RECEIPT_VERSION && length !== null
          ? `Pass the session log to verify the chain; the signature covers ${length + 1} envelopes.`
          : 'Pass the session log to verify the chain.',
    })
  } else {
    checks.push({ id: 'chain', ...(await verifyChain(receipt, options.log, options.partial === true, subtle)) })
  }

  const hosted: Json = isRecord(receipt.hosted) ? receipt.hosted : {}
  if (hosted.buyer_commitment_by === 'gateway') notes.push(NO_BUYER_LIMIT) // rule 9: I3 held for the merchant only
  if (hosted.handoff !== undefined && hosted.handoff !== null) {
    notes.push('The hand-off is merchant-reported and not covered by the signature.')
  }
  const settlement: Settlement | null =
    hosted.settlement === undefined || hosted.settlement === null ? null : settlementOf(hosted.settlement)

  const ok = checks.every((c) => c.skipped || c.ok) && sigOk && signer.kind === 'arbiter'
  return { ok, status, kid, signer, signedTerms, checks, notes, receiptVersion, settlement }
}

/** Bounds for copying unsigned, untrusted data (settlement) into the result: as the Python SDK. */
const COPY_MAX_DEPTH = 32
const COPY_MAX_NODES = 10_000
const COPY_MAX_CHARS = 100_000
const TOO_LARGE = 'present, too large or deep to show'

class TooLarge extends Error {}

function boundedCopy(value: unknown): unknown {
  let nodes = COPY_MAX_NODES
  let chars = COPY_MAX_CHARS
  const copy = (item: unknown, depth: number): unknown => {
    nodes -= 1
    if (depth > COPY_MAX_DEPTH || nodes < 0) throw new TooLarge()
    if (typeof item === 'string') {
      chars -= item.length
      if (chars < 0) throw new TooLarge()
      return item
    }
    if (item === null || typeof item === 'boolean' || typeof item === 'number') return item
    if (Array.isArray(item)) return item.map((v) => copy(v, depth + 1))
    if (isRecord(item)) {
      const out: Json = {}
      for (const [k, v] of Object.entries(item)) {
        nodes -= 1
        chars -= k.length
        if (nodes < 0 || chars < 0) throw new TooLarge()
        out[k] = copy(v, depth + 1)
      }
      return out
    }
    throw new TooLarge()
  }
  return copy(value, 0)
}

/** FR-SDK-003: merchant-reported data, never proof, copied within bounds. */
function settlementOf(raw: unknown): Settlement {
  try {
    return { signed: false, evidence: 'merchant_reported', data: boundedCopy(raw) }
  } catch (e) {
    if (!(e instanceof TooLarge) && !(e instanceof RangeError)) throw e
    return { signed: false, evidence: 'merchant_reported', data: null, shown: TOO_LARGE }
  }
}

/** `chain_length` as an integer: 12 and 12.0 are the same canonical bytes. */
function signedLength(v: unknown): number | null {
  return typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= Number.MAX_SAFE_INTEGER ? v : null
}

/** Equal as canonical JSON; false when either side is not canonicalisable. */
function same(a: unknown, b: unknown): boolean {
  try {
    return canonicalize(a) === canonicalize(b)
  } catch {
    return false
  }
}

function canonicalisable(...values: unknown[]): boolean {
  try {
    for (const v of values) canonicalize(v)
    return true
  } catch {
    return false
  }
}

const hasOwn = (o: Json, k: string) => Object.prototype.hasOwnProperty.call(o, k)

type ChainResult = { ok: boolean; detail: string }

/** Rules 2–8 of the receipt v0.2 verifier rules: same order and reasons as the Python SDK and the gateway. */
async function verifyChain(r: Receipt, log: unknown, partial: boolean, subtle: SubtleCrypto): Promise<ChainResult> {
  const payload = r.signed_payload
  if (!isRecord(payload) || !isRecord(payload.session)) return { ok: false, detail: 'no signed payload: nothing binds the log' }
  const meta = payload.session
  if (!Array.isArray(log) || log.length === 0 || !log.every(isRecord)) {
    return { ok: false, detail: 'the log must be a non-empty list of envelopes' }
  }
  const entries = log as Json[]
  let hashes: string[]
  try {
    hashes = await Promise.all(entries.map((e) => commit(e, subtle)))
  } catch {
    return { ok: false, detail: 'an envelope is not canonicalisable' }
  }
  for (let i = 1; i < entries.length; i++) {
    if (entries[i]!.prev_hash !== hashes[i - 1]) return { ok: false, detail: `envelope ${i} does not link to envelope ${i - 1}` }
  }
  if (entries.length < 2 || hashes[hashes.length - 2] !== meta.chain_head) {
    return { ok: false, detail: 'the envelope before the last is not the signed chain head' }
  }
  const problem = agreeProblem(r, payload, meta, entries[entries.length - 1]!)
  if (meta.receipt_version !== RECEIPT_VERSION) {
    if (problem === null && partial) {
      return {
        ok: true,
        detail: '0.1 receipt: the tail links to the signed chain head; its start and length are not signed, so this proves the tail only',
      }
    }
    return {
      ok: false,
      detail: problem ?? '0.1 receipt: the start and length of the chain are not signed; verify it as a partial (tail) export',
    }
  }
  if (problem !== null) return { ok: false, detail: problem }
  const length = signedLength(meta.chain_length)
  if (length === null) return { ok: false, detail: 'the signed chain_length is missing or not a whole number' }
  if (partial) {
    if (entries.length > length + 1) return { ok: false, detail: 'the log is longer than the signed chain' }
    return {
      ok: true,
      detail: `partial: the last ${entries.length} of ${length + 1} envelopes, linked and ending in the signed agreement; earlier rounds are not shown`,
    }
  }
  if (hasOwn(entries[0]!, 'prev_hash')) return { ok: false, detail: 'the first envelope has a prev_hash: not genesis' }
  if (entries[0]!.type !== 'session.open') return { ok: false, detail: 'the first envelope is not session.open' }
  if (hashes[0] !== meta.genesis_hash) return { ok: false, detail: 'the first envelope is not the signed genesis' }
  if (entries.length !== length + 1) {
    return { ok: false, detail: `the log holds ${entries.length} envelopes; the signature says ${length + 1}` }
  }
  return { ok: true, detail: `full: ${entries.length} envelopes from the signed genesis to the signed agreement, each linked to its predecessor` }
}

/** Why the last envelope is not the agreement the arbiter signed, or null. */
function agreeProblem(r: Receipt, payload: Json, meta: Json, agree: Json): string | null {
  if (agree.type !== 'session.agree') return 'the last envelope is not session.agree'
  if (agree.prev_hash !== meta.chain_head) return 'session.agree does not follow the signed chain head'
  const body = agree.payload
  if (!isRecord(body)) return 'session.agree has no payload'
  const sender = agree.sender
  if (
    !canonicalisable(body.final_terms, payload.final_terms, body.session_metadata, meta, body.agreement_artifact, r.artifact) ||
    !canonicalisable(isRecord(sender) ? sender.agent_id : null, agree.session_id, agree.message_id, agree.timestamp, body.next_step)
  ) {
    return 'session.agree is not canonicalisable'
  }
  if (!same(body.final_terms, payload.final_terms)) return 'session.agree carries terms other than the signed terms'
  if (!same(body.session_metadata, meta)) return 'session.agree carries metadata other than the signed metadata'
  if (!same(body.agreement_artifact, r.artifact)) return "session.agree carries a signature other than the receipt's"
  if (!isRecord(sender) || sender.role !== 'arbiter') return 'session.agree was not sent by the arbiter'
  if (!same(sender.agent_id, meta.arbiter_agent_id)) return 'session.agree was sent by another arbiter'
  if (!same(agree.session_id, meta.session_id)) return 'session.agree belongs to another session'
  if (meta.receipt_version === RECEIPT_VERSION) {
    if (!same(agree.message_id, meta.agree_message_id)) return 'session.agree has another message_id than the signed one'
    if (!same(agree.timestamp, meta.agreed_at)) return 'session.agree has another timestamp than the signed one'
    if (!same(body.next_step, meta.next_step)) return 'session.agree has another next_step than the signed one'
  }
  return null
}
