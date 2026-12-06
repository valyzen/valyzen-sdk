/**
 * The independent verifier's reproducers (fixtures/mint_attacks.py) and the shared
 * canonicalisation set (fixtures/mint_canonical.py), as permanent tests. The Python
 * suite runs the same files: both must give the stored verdicts.
 */
import { readFileSync } from 'node:fs'
import { gunzipSync } from 'node:zlib'
import { describe, expect, it } from 'vitest'
import { canonicalize, verifyReceipt, type ArbiterKey, type Receipt } from '../src/index'
import { load } from './support'

type Json = Record<string, unknown>
type Trusted = Record<string, { x: string; label: string; mode: 'live' | 'test'; retired_at?: string | null }>
interface AttackCase {
  receipt_text: string
  log_text?: string
  expect_ok: boolean
  allow_test: boolean
  partial: boolean
  trusted: Trusted
}

const gz = <T>(name: string): T => JSON.parse(gunzipSync(readFileSync(new URL(`../../fixtures/${name}`, import.meta.url))).toString('utf8')) as T
const CASES = gz<{ cases: Record<string, AttackCase> }>('attacks.json.gz').cases

function trusted(t: Trusted): Map<string, ArbiterKey> {
  return new Map(
    Object.entries(t).map(([kid, k]) => [
      kid,
      k.retired_at ? { x: k.x, label: k.label, mode: k.mode, retiredAt: k.retired_at } : { x: k.x, label: k.label, mode: k.mode },
    ]),
  )
}

const nest = (depth: number): unknown => {
  let v: unknown = []
  for (let i = 0; i < depth; i++) v = [v]
  return v
}

describe('verifier reproducers (fixtures/attacks.json.gz)', () => {
  it.each(Object.keys(CASES).sort())('%s', async (name) => {
    const c = CASES[name]!
    const receipt = JSON.parse(c.receipt_text) as Receipt
    const log = c.log_text === undefined ? undefined : (JSON.parse(c.log_text) as Json[])
    const r = await verifyReceipt(receipt, {
      ...(log === undefined ? {} : { log }),
      trustedKeys: trusted(c.trusted),
      allowTest: c.allow_test,
      partial: c.partial,
    })
    expect(r.ok, JSON.stringify(r.checks.filter((x) => !x.ok && !x.skipped))).toBe(c.expect_ok)
  })
})

describe('never throws, bounded copies', () => {
  it.each([33, 600, 5000, 200_000])('FR-SDK-003 a settlement nested %i deep is reported, not copied, and ok is unchanged', async (depth) => {
    const receipt = load('dev-receipt.json')
    ;(receipt.hosted as Json).settlement = nest(depth)
    ;(receipt.hosted as Json).handoff = nest(depth)
    const r = await verifyReceipt(receipt, { allowTest: true })
    expect(r.ok).toBe(true)
    expect(r.settlement).toEqual({ signed: false, evidence: 'merchant_reported', data: null, shown: 'present, too large or deep to show' })
  })

  it('FR-SDK-003 copies a small settlement as data', async () => {
    const receipt = load('dev-receipt.json')
    ;(receipt.hosted as Json).settlement = { a: { b: [1, 2, { c: null }] } }
    const r = await verifyReceipt(receipt, { allowTest: true })
    expect(r.settlement).toEqual({ signed: false, evidence: 'merchant_reported', data: { a: { b: [1, 2, { c: null }] } } })
  })

  it('FR-SDK-003 does not copy a very wide settlement', async () => {
    const receipt = load('dev-receipt.json')
    ;(receipt.hosted as Json).settlement = Object.fromEntries(Array.from({ length: 20_000 }, (_, i) => [`k${i}`, 'v'.repeat(100)]))
    const r = await verifyReceipt(receipt, { allowTest: true })
    expect(r.ok).toBe(true)
    expect(r.settlement?.data).toBeNull()
  })

  it.each(['signed_payload', 'final_terms', 'jwks', 'artifact', 'log'])('never throws on 200k-deep input in %s', async (where) => {
    const receipt = load('v02/sandbox-receipt.json') as Receipt & Json
    const log = load('v02/sandbox-log.json') as unknown as Json[]
    if (where === 'log') (log[3]!.payload as Json).x = nest(200_000)
    else (receipt[where] as Json).deep = nest(200_000)
    const r = await verifyReceipt(receipt, { log, allowTest: true })
    expect(r.ok).toBe(false)
  })

  it('turns an unexpected error into a malformed-receipt verdict', async () => {
    const hostile = new Proxy({} as Receipt, {
      get() {
        throw new Error('boom')
      },
    })
    const r = await verifyReceipt(hostile)
    expect(r.ok).toBe(false)
    expect(r.checks.map((c) => c.id)).toEqual(['receipt'])
    expect(r.checks[0]!.detail).toContain('malformed')
  })
})

describe('canonicalize parity (fixtures/canonical.json.gz)', () => {
  it('matches the Python SDK on every value, refusals included', () => {
    const cases = gz<{ text: string; canon: string | null }[]>('canonical.json.gz')
    expect(cases.length).toBeGreaterThan(3000)
    const diffs: string[] = []
    for (const c of cases) {
      let got: string | null
      try {
        got = canonicalize(JSON.parse(c.text))
      } catch {
        got = null
      }
      if (got !== c.canon) diffs.push(c.text.slice(0, 120))
    }
    expect(diffs).toEqual([])
  })

  it.each<[string, unknown]>([
    ['a lone high surrogate', '\ud800'],
    ['a lone low surrogate key', { '\udc00': 1 }],
    ['2^53', 2 ** 53],
    ['-(2^53)', -(2 ** 53)],
    ['1e308', 1e308],
    ['nesting deeper than 256', nest(257)],
  ])('refuses %s', (_name, value) => {
    expect(() => canonicalize(value)).toThrow()
  })

  it('accepts a well-formed astral character, 2^53 - 1 and nesting of 256', () => {
    expect(canonicalize('😀')).toBe('"😀"')
    expect(canonicalize(2 ** 53 - 1)).toBe('9007199254740991')
    expect(() => canonicalize(nest(256))).not.toThrow()
  })
})
