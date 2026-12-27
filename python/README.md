# PQXDH Wire Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-pqxdh-wire/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/which_breaks.py` and read it. It prints what each attacker has and what it wants.
2. Run it. It says that every attacker fails, so it wins no games yet.

   ```sh
   python3 run_game.py starters/which_breaks.py
   ```

3. Finish the rule for each goal, so that your program names exactly the attackers that succeed.

On Windows, type `py` instead of `python3`.

## The exercise

Alice starts a session with Bob. She combines three or four DH values and one post-quantum secret,
called SS, into the session key. Every game shows eight attackers, each with a fresh session of its own.
Which attackers succeed?

`scenario.info()` returns a dictionary with one entry, `cases`, a list of eight attackers. Each attacker
is a dictionary:

| Name | Value |
| --- | --- |
| `goal` | `"read"` or `"impersonate"` |
| `curve_break` | the names of the public keys for which the attacker got the private key |
| `lattice_break` | `True` if the attacker also got the secret SS of the recorded session |
| `dh_values` | the pairs of keys behind DH1, DH2, DH3 and, if Bob had a one-time key left, DH4 |

The keys:

| Name | Meaning |
| --- | --- |
| `IK_A`, `EK_A` | Alice's identity key, and the key that she makes for this one session |
| `IK_B` | Bob's identity key for DH values |
| `SPK_B`, `OPK_B` | Bob's signed prekey, and his one-time prekey |
| `SIGN_B` | Bob's signing key, which signs his prekeys |

The two goals:

- `read`: the attacker recorded the session and wants to open Alice's first message.
- `impersonate`: in a later, new session, the attacker gives Alice a bundle in Bob's name and wants to
  open the message that she then writes. Alice knows Bob's `IK_B` and `SIGN_B` and accepts no others.
  She refuses a bundle with a wrong signature. Bob's old prekeys have expired, so the attacker has to
  make new prekeys of its own. Alice makes a new `EK_A`.

`predict(scenario)` must return a list of eight answers, in the same order as `cases`: `True` if the
attacker succeeds, `False` if not.

You win a game when all eight answers are right. In every game three or four attackers succeed. Guessing
wins about 1 game in 126. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The keys stay in the other process, and the attackers try their plans only after your answer is in. Your
program may use 4 seconds for each game. An error, a broken rule or more time than that ends the whole
run, and the stopped game is not a win and not a loss.

Nothing in this game breaks a real key. An attacker with a "curve break" or a "lattice break" is simply
given the private value, as on the page.

## Three differences from the page

Python has no ML-KEM, no Ed25519 and no AES of its own.

- The page makes SS with ML-KEM-1024. This kit makes it with a second, separate curve key pair that the
  curve break does not reach. This stand-in is not post-quantum. It only plays the part of a second lock.
- The page signs prekeys with Ed25519. This kit uses XEdDSA, the signature of the PQXDH specification.
- The page seals the message with AES-256-GCM. This kit uses HMAC-SHA-256 for a keystream and a tag.

X25519, HKDF-SHA-512 and the order of its inputs are the same, and so are the right answers.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the sessions and the attackers.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the curve, the separate process and small helper functions. You do
  not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real messages. Real
systems should use a maintained and reviewed library.
