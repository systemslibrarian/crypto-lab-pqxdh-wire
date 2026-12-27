/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/which-breaks.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every attacker that was worked out by hand, with the real handshake";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: 'is won only when every prediction is right', file: frame,
    before: 'prediction === answer,',
    after: 'prediction !== answer,' },
  // The lab's own outcome.
  { name: "the attacker always has the ML-KEM secret", owner: byHand,
    before: "keysMatch: true }, lattice_break)",
    after: "keysMatch: true }, true)" },
  { name: "a missing DH value is filled in for the attacker", owner: byHand,
    before: "return randomBytes(32) // nothing better than a guess",
    after: "return x25519.getSharedSecret(pairs[first]!.secret!, pairs[second]!.open!)" },
  { name: "Alice is shown a signature made with Bob's own key", owner: byHand,
    before: "(curve_break.includes('SIGN_B') ? bob : own)",
    after: "bob" },
];
