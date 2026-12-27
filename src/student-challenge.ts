import starter from '../python/starters/which_breaks.py?raw';
import solution from '../python/solutions/which_breaks.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createWhichBreaksGame } from './challenge/which-breaks';

export function mountPqxdhWireChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'pqxdh-wire',
    level: 'Advanced',
    goal: 'Predict which broken keys are enough to read a recorded PQXDH session, and which are enough to pose as Bob later.',
    intro:
      'In the adversary workbench, the curve break opened every curve key at once. A real attacker might open one key at a time, so it matters which keys it has. You write the rule that says when an attacker succeeds. Then the lab runs every session with its real handshake code and lets each attacker try.',
    rules:
      'Every game has 8 new attackers, four for each goal. Three or four of them succeed. There are 126 possible lists of answers and all are equally likely, so guessing wins about 1 game in 126. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'which-breaks',
      label: 'Judge eight attackers',
      description:
        'Each attacker has the private keys of some of the public keys that Alice and Bob used in one recorded session. Some attackers also have the ML-KEM secret SS of that session. An attacker wants either to read the recorded message or to pose as Bob in a later session. Your program must decide for each attacker whether it succeeds.',
      inputHint:
        'Return a list of 8 answers, in the order of "cases": True if the attacker succeeds, False if not.',
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "cases", a list of 8 attackers. Each attacker is a dictionary with "goal", which is "read" or "impersonate", with "curve_break", the list of public keys whose private key the attacker has, with "lattice_break", which is True if the attacker also has SS of the recorded session, and with "dh_values", the pairs of keys behind DH1, DH2, DH3 and DH4. DH4 is missing when Bob had no one-time key left. The key names are those of the exhibits above. "SIGN_B" is the key with which Bob signs his prekeys.',
      explanation:
        'The success rate is the percentage of fresh games for which all your predictions were right. The result is about what follows once a key is broken. It says nothing about how hard it is to break X25519, Ed25519 or ML-KEM, or when that may happen.',
      card: {
        construction:
          'The session key SK comes from all DH values and SS together. DH1 uses IK_A and SPK_B, DH2 uses EK_A and IK_B, DH3 uses EK_A and SPK_B, and DH4 uses EK_A and OPK_B. If one input is wrong, SK is a different key and AES-GCM refuses it.',
        game: '"read" is about the recorded session: the attacker must compute SK of that session. "impersonate" is about a later session: the attacker gives Alice a bundle in Bob’s name and must open the message that she then writes. Alice knows IK_B and SIGN_B of the real Bob and accepts no others. Bob’s old prekeys have expired, so the attacker makes new prekeys itself. Alice makes a new EK_A.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that an attacker has every curve key but no lattice break. Before you run anything, decide what it can do: read the recording, pose as Bob, both or neither.',
        notes: [
          'No key is really broken here. The model hands the private values to the attacker, as in the workbench above.',
          'Alice and Bob compute the same DH values, each with their own private keys.',
          'In every game, three or four of the eight attackers succeed.',
        ],
        links: [
          { href: 'https://signal.org/docs/specifications/pqxdh/', label: 'The PQXDH specification, sections 3.3, 3.4 and 4.1' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Two goals, two rules.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'For reading, the program checks every DH value. One private key of the pair is enough, because Alice and Bob also compute the value with one private key each. All DH values must be known, and SS as well, because all of them go into one key. So the lattice break is always needed to read a recorded PQXDH session, and it is never enough alone. For posing as Bob, the rule is different. The attacker needs SIGN_B to sign its own prekeys and IK_B to compute DH2. It makes all other keys itself, also the ML-KEM key, so it needs no lattice break. This is what the exhibit above calls a missing guarantee: PQXDH protects the recorded session against a curve break, but it does not protect Alice from a false Bob. A program that asks for both private keys of a pair is wrong in every game here.',
      createGame: () => createWhichBreaksGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 answers, for example <code>return [True, False, False, True, False, True, False, False]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one game and write next to every DH value which of its two keys the attacker has.',
        'Write down your eight answers before you change the program.',
        'Finish the program and compare your measured success with your prediction.',
        'Find the smallest sets of curve keys that give all four DH values. There is more than one.',
        'Suppose that a curve break becomes possible in ten years. Say what an attacker can then do with sessions recorded today, and what it can do with new sessions.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  });
}
