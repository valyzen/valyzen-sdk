import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { ARBITER_KEYS, canonicalize, verifyReceipt, type Receipt } from '../src/index'
import { trust } from './support'

const load = (name: string) => JSON.parse(readFileSync(new URL(`../../fixtures/${name}`, import.meta.url), 'utf8')) as Receipt
const check = (r: Awaited<ReturnType<typeof verifyReceipt>>, id: string) => r.checks.find((c) => c.id === id)!

type Log = Record<string, unknown>[]

/** The live v0.2 receipt and session log from a local gateway (ephemeral key). */
const sandbox = () => [load('v02/sandbox-receipt.json'), load('v02/sandbox-log.json') as unknown as Log] as const

describe('verifyReceipt', () => {
  it('verifies a real dev receipt and names the dev arbiter', async () => {
    const r = await verifyReceipt(load('dev-receipt.json'), { allowTest: true })
    expect(r.ok).toBe(true)
    expect(r.status).toBe('valid')
    expect(r.signer).toEqual({ kind: 'arbiter', label: 'the Valyzen development arbiter', mode: 'test' })
    expect(r.signedTerms?.price.amount_minor).toBe(41900)
    expect(check(r, 'chain').skipped).toBe(true)
  })

  it('does not accept a test-mode receipt as proof unless asked to', async () => {
    const r = await verifyReceipt(load('dev-receipt.json'))
    expect(check(r, 'signature').ok).toBe(true)
    expect(check(r, 'mode').ok).toBe(false)
    expect(r.ok).toBe(false)
  })

  it('FR-SDK-002 verifies a whole v0.2 session log in full', async () => {
    const [receipt, log] = sandbox()
    const r = await verifyReceipt(receipt, { log, trustedKeys: trust(receipt), allowTest: true })
    expect(r.ok).toBe(true)
    expect(r.receiptVersion).toBe('0.2')
    expect(check(r, 'chain').detail).toMatch(/^full: 13 envelopes/)
  })

  it('treats a closed session as unsigned, not forged', async () => {
    const receipt = { ...load('dev-receipt.json'), state: 'closed', artifact: null, signed_payload: null, final_terms: null }
    const r = await verifyReceipt(receipt)
    expect(r.status).toBe('unsigned')
    expect(r.ok).toBe(false)
  })

  // The 0.0 gateway SDK reported valid here: the signed payload is intact, the receipt's terms are not.
  it('fails tampered final_terms even though the signature is valid', async () => {
    const receipt = load('dev-receipt.json')
    receipt.final_terms!.price.amount_minor = 100
    const r = await verifyReceipt(receipt)
    expect(check(r, 'signature').ok).toBe(true)
    expect(check(r, 'terms').ok).toBe(false)
    expect(r.ok).toBe(false)
    expect(r.signedTerms?.price.amount_minor).toBe(41900)
  })

  it('breaks the signature when the signed payload is edited', async () => {
    const receipt = load('dev-receipt.json')
    receipt.signed_payload!.final_terms.price.amount_minor = 100
    receipt.final_terms!.price.amount_minor = 100
    expect((await verifyReceipt(receipt)).status).toBe('invalid')
  })

  it("refuses a receipt signed with someone else's key", async () => {
    const r = await verifyReceipt(load('forged-receipt.json'))
    expect(check(r, 'signature').ok).toBe(true)
    expect(r.signer.kind).toBe('unknown')
    expect(r.ok).toBe(false)
  })

  it('refuses our kid carrying a different key', async () => {
    const r = await verifyReceipt(load('forged-kid-receipt.json'))
    expect(ARBITER_KEYS.has(r.kid!)).toBe(true)
    expect(r.ok).toBe(false)
  })

  it('refuses two keys under one kid', async () => {
    const receipt = load('dev-receipt.json')
    receipt.jwks!.keys.push({ ...receipt.jwks!.keys[0]! })
    expect((await verifyReceipt(receipt)).ok).toBe(false)
  })

  it('rejects non-base64url signatures instead of decoding leniently', async () => {
    const receipt = load('dev-receipt.json')
    receipt.artifact!.signature = receipt.artifact!.signature.replace(/-/g, '+').replace(/_/g, '/') + '=='
    expect((await verifyReceipt(receipt)).status).toBe('invalid')
  })

  it.each<[string, (log: Log) => unknown, string]>([
    ['an edited envelope', (log) => (log[2] = { ...log[2], payload: { i: 99 } }), 'does not link'],
    ['a truncated log', (log) => log.pop(), 'not the signed chain head'],
    ['a reordered log', (log) => log.reverse(), 'does not link'],
  ])('FR-SDK-002 fails the chain for %s', async (_name, mutate, expected) => {
    const [receipt, log] = sandbox()
    mutate(log)
    const r = await verifyReceipt(receipt, { log, trustedKeys: trust(receipt), allowTest: true })
    expect(check(r, 'chain').ok).toBe(false)
    expect(check(r, 'chain').detail).toContain(expected)
    expect(r.ok).toBe(false)
  })

  it.each<[string, unknown]>([
    ['NaN', Number.NaN],
    ['Infinity', Number.POSITIVE_INFINITY],
    ['a BigInt', 10n],
  ])('FR-SDK-002 fails cleanly on an envelope holding %s', async (_name, value) => {
    const [receipt, log] = sandbox()
    ;(log[4]!.payload as Record<string, unknown>).x = value
    const r = await verifyReceipt(receipt, { log, trustedKeys: trust(receipt), allowTest: true })
    expect(r.ok).toBe(false)
    expect(check(r, 'chain').detail).toBe('an envelope is not canonicalisable')
  })

  it.each<[string, unknown]>([
    ['an empty array', []],
    ['a string', 'x'],
    ['a number', 7],
    ['an object', { type: 'session.agree' }],
    ['an array of null', [null]],
  ])('FR-SDK-002 never throws on a log that is %s', async (_name, log) => {
    const [receipt] = sandbox()
    const r = await verifyReceipt(receipt, { log: log as Log, trustedKeys: trust(receipt), allowTest: true })
    expect(check(r, 'chain').ok).toBe(false)
    expect(r.ok).toBe(false)
  })

  it.each([false, true])('FR-SDK-002 binds every signed field of every envelope (partial=%s), as Python does', async (partial) => {
    const [receipt, log] = sandbox()
    const verify = async (l: Log) => (await verifyReceipt(receipt, { log: l, trustedKeys: trust(receipt), allowTest: true, partial })).ok
    expect(await verify(log)).toBe(true)
    const passed = new Set<string>()
    for (let i = 0; i < log.length; i++) {
      const edits: [string, (l: Log) => void][] = []
      for (const key of Object.keys(log[i]!)) {
        edits.push([`${i}.${key}=X`, (l) => (l[i]![key] = 'X')])
        edits.push([`${i}.${key}=None`, (l) => (l[i]![key] = null)])
        edits.push([`${i}.${key} deleted`, (l) => delete l[i]![key]])
      }
      for (const key of Object.keys((log[i]!.payload as Record<string, unknown>) ?? {})) {
        edits.push([`${i}.payload.${key}=X`, (l) => ((l[i]!.payload as Record<string, unknown>)[key] = 'X')])
      }
      edits.push([`${i}.extra added`, (l) => (l[i]!.extra = 1)])
      for (const [name, edit] of edits) {
        const copy = structuredClone(log)
        edit(copy)
        if (await verify(copy)) passed.add(name)
      }
    }
    // The reference does not bind the agree envelope's own oanp_version or refuse extra fields (see the Python test).
    expect([...passed].sort()).toEqual(['12.extra added', '12.oanp_version deleted', '12.oanp_version=None', '12.oanp_version=X'])
  })

  it('FR-SDK-003 reports settlement as merchant evidence and never changes ok', async () => {
    const [receipt, log] = sandbox()
    const before = await verifyReceipt(receipt, { log, trustedKeys: trust(receipt), allowTest: true })
    ;(receipt.hosted as Record<string, unknown>).settlement = { order_id: 'A-1', line_amount_minor: 39982 }
    const r = await verifyReceipt(receipt, { log, trustedKeys: trust(receipt), allowTest: true })
    expect(r.ok).toBe(before.ok)
    expect(r.settlement).toEqual({ signed: false, evidence: 'merchant_reported', data: { order_id: 'A-1', line_amount_minor: 39982 } })
    expect(r.notes).toContain('merchant verified; the buyer set no private limit')
  })

  it('canonicalises with sorted keys and no whitespace', () => {
    expect(canonicalize({ b: 1, a: [true, null, 'x'] })).toBe('{"a":[true,null,"x"],"b":1}')
  })

  it('agrees with the Python SDK on the shared fixtures', async () => {
    const results = await Promise.all(
      ['dev', 'forged', 'forged-kid'].map((f) => verifyReceipt(load(`${f}-receipt.json`), { allowTest: true })),
    )
    expect(results.map((r) => [r.ok, r.signer.kind])).toEqual([
      [true, 'arbiter'],
      [false, 'unknown'],
      [false, 'unknown'],
    ])
  })
})
