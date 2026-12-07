/**
 * FR-SDK-002/003: the shared verdicts in fixtures/cases.json (attack list 1–10).
 * python/tests/test_shared_cases.py runs the same cases; both suites must agree.
 */
import { describe, expect, it } from 'vitest'
import { ARBITER_KEYS, commit, verifyReceipt, type ArbiterKey, type Receipt } from '../src/index'
import { load } from './support'

type Json = Record<string, unknown>
type Op = Json & { op: string }
type Trust = 'embedded' | { embedded?: boolean; retired_at?: string; kid?: string; x?: string } | null
interface Case {
  name: string
  receipt: string
  log: string | null
  trust?: Trust
  allow_test?: boolean
  partial?: boolean
  ops?: Op[]
  expect: Json
}

const CASES = load<{ cases: Case[] }>('cases.json').cases

const at = <T>(list: T[], i: number): number => (i < 0 ? list.length + i : i)

function walk(root: unknown, path: (string | number)[]): [Record<string | number, unknown>, string | number] {
  let node = root as Record<string | number, unknown>
  for (const step of path.slice(0, -1)) {
    const key = typeof step === 'number' && Array.isArray(node) ? at(node, step) : step
    node = node[key] as Record<string | number, unknown>
  }
  const last = path[path.length - 1]!
  return [node, typeof last === 'number' && Array.isArray(node) ? at(node, last) : last]
}

async function apply(op: Op, receipt: Receipt, log: unknown): Promise<unknown> {
  const list = log as Json[]
  switch (op.op) {
    case 'drop_first':
      return list.slice(op.n as number)
    case 'drop_last':
      return list.slice(0, -(op.n as number))
    case 'insert_copy':
      list.splice(op.at as number, 0, structuredClone(list[op.from as number]!))
      return list
    case 'swap': {
      const [i, j] = [op.i as number, op.j as number]
      ;[list[i], list[j]] = [list[j]!, list[i]!]
      return list
    }
    case 'replace_log':
      return structuredClone(op.value)
    case 'chain_from_log':
      receipt.chain = { head: await commit(list[list.length - 1]), length: list.length, retention_days: 90 }
      return list
    case 'set':
    case 'delete': {
      const [node, key] = walk(op.on === 'receipt' ? receipt : list, op.path as (string | number)[])
      if (op.op === 'set') node[key] = structuredClone(op.value)
      else if (Array.isArray(node)) node.splice(key as number, 1)
      else delete node[key]
      return list
    }
    default:
      throw new Error(`unknown op ${op.op}`)
  }
}

function trusted(c: Case, receipt: Receipt): ReadonlyMap<string, ArbiterKey> {
  const spec = c.trust
  if (spec === undefined || spec === null) return ARBITER_KEYS
  const jwk = receipt.jwks!.keys[0]!
  const label = 'the local test arbiter'
  if (spec === 'embedded') return new Map([[jwk.kid!, { x: jwk.x!, label, mode: 'test' }]])
  if (spec.embedded) {
    const key: ArbiterKey = spec.retired_at ? { x: jwk.x!, label, mode: 'test', retiredAt: spec.retired_at } : { x: jwk.x!, label, mode: 'test' }
    return new Map([[jwk.kid!, key]])
  }
  return new Map([[spec.kid!, { x: spec.x!, label, mode: 'test' }]])
}

async function run(c: Case) {
  const receipt = load(c.receipt)
  let log: unknown = c.log ? load<unknown>(c.log) : undefined
  for (const op of c.ops ?? []) log = await apply(op, receipt, log)
  return verifyReceipt(receipt, {
    ...(log === undefined ? {} : { log: log as Json[] }),
    trustedKeys: trusted(c, receipt),
    allowTest: c.allow_test ?? false,
    partial: c.partial ?? false,
  })
}

describe('shared cases (fixtures/cases.json)', () => {
  it.each(CASES.map((c) => [c.name, c] as const))('FR-SDK-002 %s', async (_name, c) => {
    const r = await run(c)
    const e = c.expect
    const by = (id: string) => r.checks.find((x) => x.id === id)!
    expect(r.ok, JSON.stringify(r.checks)).toBe(e.ok)
    if ('chain_ok' in e) {
      if (e.chain_ok === 'skipped') expect(by('chain').skipped).toBe(true)
      else {
        expect(by('chain').skipped ?? false).toBe(false)
        expect(by('chain').ok, by('chain').detail).toBe(e.chain_ok)
      }
    }
    if ('chain' in e) expect(by('chain').detail).toContain(e.chain)
    if ('signer_ok' in e) expect(by('signer').ok).toBe(e.signer_ok)
    if ('signer' in e) expect(by('signer').detail).toContain(e.signer)
    if ('mode_ok' in e) expect(by('mode').ok).toBe(e.mode_ok)
    if ('note' in e) expect(r.notes.some((n) => n.includes(e.note as string))).toBe(true)
    if ('no_note' in e) expect(r.notes.some((n) => n.includes(e.no_note as string))).toBe(false)
    if ('receipt_version' in e) expect(r.receiptVersion).toBe(e.receipt_version)
    if ('settlement' in e) {
      if (e.settlement === null) expect(r.settlement).toBeNull()
      else expect(r.settlement).toMatchObject({ signed: false, evidence: e.settlement })
    }
  })
})
