/**
 * Challenge game: say which broken keys are enough.
 *
 * Every game has eight attackers. Each has the private keys of some of the curve keys of one session,
 * and some also have the ML-KEM secret of that session. Four want to read the recorded message and
 * four want to pose as Bob in a later session. The student predicts which of them succeed. Then the
 * lab runs every session with its own handshake code and lets each attacker try with exactly the
 * keys that it has.
 */
import { x25519 } from '@noble/curves/ed25519.js'
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments'

import { decryptInitialMessage } from '../crypto/aead'
import { createAdversaryGrant } from '../model/quantum'
import { HandshakeAbort, runAlice } from '../pqxdh/alice'
import { runBob } from '../pqxdh/bob'
import { createBobState, publishBundle } from '../pqxdh/bundle'
import { deriveSessionKey } from '../pqxdh/kdf'
import { createScenarioGame, drawAnswers, randomBelow, shuffled, yesOrNo, type Outcome } from './scenario-game'

/** The page's own names, and SIGN_B for the Ed25519 key with which Bob signs his prekeys. */
export const KEYS = ['IK_A', 'EK_A', 'IK_B', 'SPK_B', 'OPK_B', 'SIGN_B'] as const
export type KeyName = (typeof KEYS)[number]
type Pair = readonly [KeyName, KeyName]
/** The two keys behind DH1, DH2, DH3 and DH4. */
export const DH_VALUES: readonly Pair[] = [['IK_A', 'SPK_B'], ['EK_A', 'IK_B'], ['EK_A', 'SPK_B'], ['EK_A', 'OPK_B']]

export const CASES = 8
/** This many attackers succeed in a game: three or four. */
export const FEWEST = 3
export const MOST = 4

const randomBytes = (size: number): Uint8Array => crypto.getRandomValues(new Uint8Array(size))

export interface Case {
  readonly goal: 'read' | 'impersonate'
  readonly curve_break: readonly KeyName[]
  readonly lattice_break: boolean
  readonly dh_values: readonly Pair[]
}

export const rules = yesOrNo({
  exercise: 'which-breaks',
  noun: 'attacker',
  shape: 'True if the attacker succeeds, False if not.',
  yes: 'that the attacker succeeds',
  no: 'that the attacker does not succeed',
})

export interface Reading {
  readonly right: boolean
  readonly careless: {
    readonly everyKeyNeeded: boolean
    readonly onlyAliceHelps: boolean
    readonly curveIsEnough: boolean
    readonly latticeIsEnough: boolean
    readonly latticeProtectsBob: boolean
    readonly signingKeyIsEnough: boolean
    readonly identityKeyIsEnough: boolean
  }
}

/** Think a case through on paper: the right answer, and seven careless ones. */
export function readCase({ goal, curve_break, lattice_break, dh_values }: Case): Reading {
  const has = (name: KeyName) => curve_break.includes(name)
  if (goal === 'impersonate') {
    const right = has('SIGN_B') && has('IK_B')
    return {
      right,
      careless: {
        everyKeyNeeded: right, onlyAliceHelps: right, curveIsEnough: right, latticeIsEnough: right,
        latticeProtectsBob: right && lattice_break, signingKeyIsEnough: has('SIGN_B'), identityKeyIsEnough: has('IK_B'),
      },
    }
  }
  // Alice and Bob each compute a DH value with one private key, so one of the two is enough.
  const curve = dh_values.every(([first, second]) => has(first) || has(second))
  const right = curve && lattice_break
  return {
    right,
    careless: {
      everyKeyNeeded: lattice_break && dh_values.every(([first, second]) => has(first) && has(second)),
      onlyAliceHelps: lattice_break && has('IK_A') && has('EK_A'),
      curveIsEnough: curve,
      latticeIsEnough: lattice_break,
      latticeProtectsBob: right, signingKeyIsEnough: right, identityKeyIsEnough: right,
    },
  }
}

function randomCase(goal: Case['goal']): Case {
  const dh_values = DH_VALUES.slice(0, randomBelow(3) === 0 ? 3 : 4)
  const exists = KEYS.filter((name) => name !== 'OPK_B' || dh_values.length === 4)
  return { goal, curve_break: exists.filter(() => randomBelow(2) === 1), lattice_break: randomBelow(2) === 1, dh_values }
}

/** Draw the answers first, then attackers that have them and in which every careless rule is wrong. */
export function drawCases(): Case[] {
  let answers = drawAnswers(CASES, FEWEST)
  while (answers.filter(Boolean).length > MOST) answers = drawAnswers(CASES, FEWEST)
  for (;;) {
    const goals = shuffled(Array.from({ length: CASES }, (_, place) => (place % 2 === 0 ? 'read' as const : 'impersonate' as const)))
    const cases = goals.map((goal, place) => {
      let one = randomCase(goal)
      while (readCase(one).right !== answers[place]) one = randomCase(goal)
      return one
    })
    const reading = cases.map(readCase)
    const names = Object.keys(reading[0]!.careless) as (keyof Reading['careless'])[]
    if (names.every((name) => reading.some((one) => one.careless[name] !== one.right))) return cases
  }
}

/* ---------- Running it ---------- */

const TEXT = 'PQXDH initial message'
const said = (bytes: Uint8Array): boolean => new TextDecoder().decode(bytes) === TEXT

export function runCase(one: Case): Promise<Outcome<boolean>> {
  return one.goal === 'read' ? tryToRead(one) : tryToImpersonate(one)
}

/** The recorded session, with exactly the private keys that the attacker has. */
async function tryToRead({ curve_break, lattice_break, dh_values }: Case): Promise<Outcome<boolean>> {
  const bobState = createBobState()
  const bundle = publishBundle(bobState, { includeCurveOneTime: dh_values.length === 4 })
  const alice = await runAlice(bundle)
  const bob = await runBob(bobState, bundle, alice.message)
  const { curvePrivateKeys, kemSharedSecret } = createAdversaryGrant({ bobState, bundle, alice, bob, keysMatch: true }, lattice_break)
  const { message } = alice
  const pairs: Record<string, { readonly open: Uint8Array | undefined; readonly secret: Uint8Array | undefined }> = {
    IK_A: { open: message.aliceIdentityPublic, secret: curvePrivateKeys.aliceIdentity },
    EK_A: { open: message.aliceEphemeralPublic, secret: curvePrivateKeys.aliceEphemeral },
    IK_B: { open: bundle.identityDhPublic, secret: curvePrivateKeys.bobIdentity },
    SPK_B: { open: bundle.signedPrekeyPublic, secret: curvePrivateKeys.bobSignedPrekey },
    OPK_B: { open: bundle.oneTimePrekeyPublic, secret: curvePrivateKeys.bobOneTimePrekey },
  }
  const missing: string[] = []
  const values = dh_values.map(([first, second], place) => {
    for (const [mine, theirs] of [[first, second], [second, first]] as const) {
      if (curve_break.includes(mine)) return x25519.getSharedSecret(pairs[mine]!.secret!, pairs[theirs]!.open!)
    }
    missing.push(`DH${place + 1}`)
    return randomBytes(32) // nothing better than a guess
  })
  if (!kemSharedSecret) missing.push('SS')
  const [dh1, dh2, dh3, dh4] = values as [Uint8Array, Uint8Array, Uint8Array, Uint8Array | undefined]
  const key = deriveSessionKey({ dh1, dh2, dh3, ...(dh4 ? { dh4 } : {}), sharedSecret: kemSharedSecret ?? randomBytes(32) })
  const read = await decryptInitialMessage(key, { nonce: message.aeadNonce, ciphertext: message.aeadCiphertext }, alice.associatedData)
    .then(said, () => false) // AES-GCM refused the key
  return {
    answer: read,
    why: read
      ? 'The attacker computed every DH value and SS, derived SK and opened the recorded message.'
      : `The attacker could not compute ${missing.join(', ')}, so it derived a wrong key and the recorded message stayed closed.`,
    evidence: { goal: 'read', missing },
  }
}

/** A later session. Alice knows Bob's two public identity keys and accepts no others. */
async function tryToImpersonate({ curve_break }: Case): Promise<Outcome<boolean>> {
  const bob = createBobState()
  const own = createBobState()
  // Where the attacker lacks Bob's private key it uses its own, which does not fit the public key.
  const forged = {
    ...own,
    identityDh: { publicKey: bob.identityDh.publicKey, secretKey: (curve_break.includes('IK_B') ? bob : own).identityDh.secretKey },
    identitySigning: { publicKey: bob.identitySigning.publicKey, secretKey: (curve_break.includes('SIGN_B') ? bob : own).identitySigning.secretKey },
  }
  const bundle = publishBundle(forged)
  const refused = (error: unknown): undefined => {
    if (error instanceof HandshakeAbort) return undefined
    throw error
  }
  const alice = await runAlice(bundle).catch(refused)
  const opened = alice && await runBob(forged, bundle, alice.message).catch(refused)
  const answer = opened !== undefined && said(opened.plaintext)
  return {
    answer,
    why: answer
      ? 'Alice accepted the bundle that the attacker signed with SIGN_B, and with IK_B and its own prekeys the attacker opened her message.'
      : alice
        ? 'Alice accepted the bundle, but the attacker did not have IK_B. It could not compute DH2, so her message stayed closed.'
        : 'Alice refused the bundle. The attacker did not have SIGN_B, so the signatures on its prekeys were not valid for Bob’s signing key.',
    evidence: { goal: 'impersonate', bundle_accepted: alice !== undefined },
  }
}

/** One fresh game for the browser Challenge. */
export function createWhichBreaksGame(cases: readonly Case[] = drawCases()): StudentGame<boolean[]> {
  return createScenarioGame(rules, {
    info: { cases: cases.map((one) => ({ ...one, curve_break: [...one.curve_break], dh_values: one.dh_values.map((pair) => [...pair]) })) },
    names: cases.map((_, place) => `attacker ${place + 1}`),
    run: async () => {
      const outcomes: Outcome<boolean>[] = []
      for (const one of cases) outcomes.push(await runCase(one))
      return outcomes
    },
  })
}
