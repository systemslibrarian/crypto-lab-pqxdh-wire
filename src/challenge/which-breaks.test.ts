import { describe, expect, it } from 'vitest'

import fixture from '../../python/fixtures/attackers.json'
import { CASES, FEWEST, MOST, createWhichBreaksGame, drawCases, readCase, runCase, type Case } from './which-breaks'

/** Attackers with answers worked out by hand. The Python kit reproduces the same file. */
const attackers = fixture.cases as unknown as { why: string; case: Case; succeeds: boolean }[]

interface Info { cases: { goal: string; curve_break: string[]; lattice_break: boolean; dh_values: string[][] }[] }

/** A student's program, written again here from the rules of the game: two goals, two rules. */
const judge = (info: Info, bothKeys = false): boolean[] => info.cases.map(({ goal, curve_break, lattice_break, dh_values }) => {
  const has = (name: string) => curve_break.includes(name)
  if (goal === 'impersonate') return has('SIGN_B') && has('IK_B')
  return lattice_break && dh_values.every((pair) => (bothKeys ? pair.every(has) : pair.some(has)))
})

describe('Which breaks are enough Challenge', () => {
  it('reproduces every attacker that was worked out by hand, with the real handshake', async () => {
    expect(attackers).toHaveLength(10)
    for (const { why, case: one, succeeds } of attackers) {
      expect((await runCase(one)).answer, why).toBe(succeeds)
      expect(readCase(one).right, why).toBe(succeeds)
    }
  })

  it('gives the program the eight attackers and nothing about the outcome', async () => {
    const cases = attackers.slice(0, CASES).map((one) => one.case)
    expect(await createWhichBreaksGame(cases).oracles.info!(null)).toEqual({ cases })
  })

  it('is won in fresh games with one key of each pair, and never by asking for both', async () => {
    for (let trial = 0; trial < 10; trial += 1) {
      const cases = drawCases()
      const game = createWhichBreaksGame(cases)
      const info = await game.oracles.info!(null) as unknown as Info
      expect(await game.finish(game.parseResult(judge(info)))).toMatchObject({ won: true, title: 'All 8 predictions are right' })
      const careless = createWhichBreaksGame(cases)
      const lost = await careless.finish(careless.parseResult(judge(info, true)))
      expect(lost.won).toBe(false)
      expect(lost.detail).toMatch(/^Your program predicted that the attacker does not succeed\. The attacker computed every DH value and SS/)
    }
  }, 30_000)

  it('draws all 126 lists of answers, and all seven careless rules fail every time', () => {
    const lists = new Set<string>()
    for (let draw = 0; draw < 1500; draw += 1) {
      const cases = drawCases()
      const reading = cases.map(readCase)
      const yes = reading.filter((one) => one.right).length
      expect(yes >= FEWEST && yes <= MOST).toBe(true)
      expect(cases.filter((one) => one.goal === 'read')).toHaveLength(CASES / 2)
      expect(cases.every((one) => one.dh_values.length === 4 || !one.curve_break.includes('OPK_B'))).toBe(true)
      for (const rule of Object.keys(reading[0]!.careless) as (keyof (typeof reading)[0]['careless'])[]) {
        expect(reading.some((one) => one.careless[rule] !== one.right), rule).toBe(true)
      }
      lists.add(reading.map((one) => one.right).join())
    }
    // Each list is missing after 1,500 draws with a chance of about 1 in 150,000.
    expect(lists.size).toBe(126)
  })

  it('names the value that was missing, and the check that stopped a false Bob', async () => {
    const base = { goal: 'read' as const, lattice_break: true, dh_values: attackers[0]!.case.dh_values }
    expect((await runCase({ ...base, curve_break: ['IK_B', 'SPK_B'] })).why).toContain('could not compute DH4,')
    expect((await runCase({ ...base, curve_break: ['EK_A'], lattice_break: false })).why).toContain('could not compute DH1, SS,')
    const pose = { ...base, goal: 'impersonate' as const }
    expect(await runCase({ ...pose, curve_break: ['IK_B'] })).toMatchObject({ answer: false, why: expect.stringContaining('Alice refused the bundle.'), evidence: { bundle_accepted: false } })
    expect(await runCase({ ...pose, curve_break: ['SIGN_B'] })).toMatchObject({ answer: false, why: expect.stringContaining('It could not compute DH2'), evidence: { bundle_accepted: true } })
  })
})
