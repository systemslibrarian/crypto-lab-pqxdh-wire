"""The PQXDH Wire game: eight attackers, and for each one the question whether its plan works.

An attacker either tries to read a recorded session, or it tries to pose as Bob in a later one.
Your job is to predict which attackers succeed.

This file is a separate Python version of the game on the page. The four DH values, HKDF-SHA-512 and
the order of its inputs are the same. Three parts are different, because Python has no ML-KEM, no
Ed25519 and no AES of its own. The post-quantum secret comes from a second, separate curve key pair
that the curve break does not reach. The signatures are XEdDSA, which Signal uses. A message is sealed
with HMAC-SHA-256: one part makes a keystream, another part makes a tag.
"""

import hmac
import secrets

from labkit.curve25519 import new_key_pair, sign, verify, x25519
from labkit.scenario import Game, Outcome, Round, draw_answers, shuffled, yes_or_no

EXERCISES = ("which-breaks",)
CASES = 8
SUCCEED = (3, 4)  # this many attackers succeed, and the others fail
GOALS = ("read", "impersonate")
KEYS = ["IK_A", "EK_A", "IK_B", "SPK_B", "OPK_B", "SIGN_B"]
DH_VALUES = [["IK_A", "SPK_B"], ["EK_A", "IK_B"], ["EK_A", "SPK_B"], ["EK_A", "OPK_B"]]
TEXT = b"PQXDH initial message"

RULES = yes_or_no("attacker", "True if the attacker succeeds, False if not.",
                  "that the attacker succeeds", "that the attacker fails")


# ---------- The session key and the first message ----------

def hkdf_sha512(key, info, size, salt=bytes(64)):
    """HKDF-SHA-512, RFC 5869: extract, then expand."""
    inner, out, last = hmac.digest(salt, key, "sha512"), b"", b""
    while len(out) < size:
        last = hmac.digest(inner, last + info + bytes([len(out) // 64 + 1]), "sha512")
        out += last
    return out[:size]


def session_key(dh_values, kem_secret):
    """32 bytes of 0xFF, the DH values in their order, and the secret of the KEM go into one HKDF."""
    return hkdf_sha512(b"\xff" * 32 + b"".join(dh_values) + kem_secret, b"PQXDH_CURVE25519_SHA-512_ML-KEM-1024", 32)


def _parts(key, text):
    stream = b"".join(hmac.digest(key, b"stream" + bytes([block]), "sha256") for block in range(len(text) // 32 + 1))
    return bytes(a ^ b for a, b in zip(text, stream))


def seal(key, text, public_keys):
    body = _parts(key, text)
    return body, hmac.digest(key, b"tag" + public_keys + body, "sha256")


def unseal(key, sealed, public_keys):
    """Return the text, or None when the tag does not fit this key."""
    body, tag = sealed
    return _parts(key, body) if hmac.compare_digest(tag, hmac.digest(key, b"tag" + public_keys + body, "sha256")) else None


def kem_send(public_key):
    """The stand-in for ML-KEM: a ciphertext for the owner of this key, and the shared secret."""
    pair = new_key_pair()
    return pair["public"], hkdf_sha512(x25519(pair["private"], public_key), b"KEM stand-in", 32)


def kem_open(private_key, ciphertext):
    return hkdf_sha512(x25519(private_key, ciphertext), b"KEM stand-in", 32)


# ---------- Bob, his bundle, and Alice ----------

def new_bob():
    return {name: new_key_pair() for name in ("IK_B", "SPK_B", "OPK_B", "SIGN_B", "PQOPK_B")}


def publish(owner, with_one_time_key=True):
    """The public keys of a bundle."""
    names = ["IK_B", "SIGN_B", "SPK_B", "PQOPK_B"] + ["OPK_B"] * with_one_time_key
    return {name: owner[name]["public"] for name in names}


def sign_prekeys(owner):
    return {name: sign(owner["SIGN_B"]["private"], owner[name]["public"]) for name in ("SPK_B", "PQOPK_B")}


def alice_accepts(bundle, signatures):
    """Alice checks both signatures with Bob's signing key."""
    return all(verify(bundle["SIGN_B"], bundle[name], signature) for name, signature in signatures.items())


def alice_writes(alice, bundle):
    """Alice sends her first message. Also returned: her private keys of this session."""
    own = {"IK_A": alice, "EK_A": new_key_pair()}
    pairs = [pair for pair in DH_VALUES if pair[1] in bundle]
    ciphertext, secret = kem_send(bundle["PQOPK_B"])
    key = session_key([x25519(own[mine]["private"], bundle[theirs]) for mine, theirs in pairs], secret)
    public = {"IK_A": alice["public"], "EK_A": own["EK_A"]["public"], **bundle}
    names = public["IK_A"] + public["IK_B"] + public["PQOPK_B"]
    return {"pairs": pairs, "public": public, "names": names, "ciphertext": ciphertext, "sealed": seal(key, TEXT, names)}, own


def open_message(message, private_keys, kem_secret):
    """Try to open a first message with these private keys. Either side of a pair gives the DH value."""
    values, missing = [], []
    for number, (first, second) in enumerate(message["pairs"], 1):
        if first in private_keys:
            values.append(x25519(private_keys[first], message["public"][second]))
        elif second in private_keys:
            values.append(x25519(private_keys[second], message["public"][first]))
        else:
            missing.append(f"DH{number}")
            values.append(secrets.token_bytes(32))  # nothing better than a guess
    if kem_secret is None:
        missing.append("SS")
    key = session_key(values, kem_secret or secrets.token_bytes(32))
    return unseal(key, message["sealed"], message["names"]) == TEXT, missing


# ---------- Drawing the attackers ----------

def read_case(case):
    """Think a case through on paper: the right answer, and seven careless ones.

    Careless about reading: "every listed key is needed", "Alice's two keys are needed", "the curve
    break alone is enough", "the lattice break alone is enough". Careless about posing as Bob: "the
    lattice break is needed too", "the signing key alone is enough", "the key IK_B alone is enough".
    """
    opened, pairs, lattice = set(case["curve_break"]), case["dh_values"], case["lattice_break"]
    if case["goal"] == "impersonate":
        right = {"SIGN_B", "IK_B"} <= opened
        return right, right, right, right, right, right and lattice, "SIGN_B" in opened, "IK_B" in opened
    curve = all(first in opened or second in opened for first, second in pairs)
    right = curve and lattice
    every = all(first in opened and second in opened for first, second in pairs)
    return right, every and lattice, {"IK_A", "EK_A"} <= opened and lattice, curve, lattice, right, right, right


def _random_case(goal):
    pairs = [list(pair) for pair in DH_VALUES[:4 if secrets.randbelow(3) else 3]]
    exists = [name for name in KEYS if name != "OPK_B" or len(pairs) == 4]
    return {"goal": goal, "curve_break": [name for name in exists if secrets.randbelow(2)],
            "lattice_break": secrets.randbelow(2) == 1, "dh_values": pairs}


def draw_cases():
    """Draw the answers first, then attackers that have them and that catch all seven careless rules."""
    answers = draw_answers(CASES, min(SUCCEED))
    while sum(answers) not in SUCCEED:
        answers = draw_answers(CASES, min(SUCCEED))
    while True:
        cases = []
        for goal, answer in zip(shuffled(GOALS * (CASES // 2)), answers):
            case = _random_case(goal)
            while read_case(case)[0] != answer:
                case = _random_case(goal)
            cases.append(case)
        right, *careless = zip(*map(read_case, cases))
        if right not in careless:
            return cases


# ---------- Running it ----------

def run_case(case):
    """Play the session of one case with real keys, and let the attacker try its plan."""
    return (try_to_read if case["goal"] == "read" else try_to_impersonate)(case)


def try_to_read(case):
    """The recorded session. Bob made the bundle himself, so its signatures are not played out here."""
    bob = new_bob()
    message, own = alice_writes(new_key_pair(), publish(bob, len(case["dh_values"]) == 4))
    private_keys = {name: {**bob, **own}[name]["private"] for name in case["curve_break"]}
    kem_secret = kem_open(bob["PQOPK_B"]["private"], message["ciphertext"]) if case["lattice_break"] else None
    success, missing = open_message(message, private_keys, kem_secret)
    if success:
        return Outcome(True, "The attacker computed every DH value and SS, derived SK and opened the recorded message.")
    return Outcome(False, f"The attacker could not compute {', '.join(missing)}, so it derived a wrong key and the recorded message stayed closed.")


def try_to_impersonate(case):
    """A later session. The attacker makes its own prekeys and shows Alice Bob's two public identity keys."""
    opened, alice, bob = case["curve_break"], new_key_pair(), {"IK_B": new_key_pair(), "SIGN_B": new_key_pair()}
    fake = new_bob()
    for name, pair in bob.items():
        fake[name] = {"public": pair["public"], "private": pair["private"] if name in opened else fake[name]["private"]}
    bundle = publish(fake)
    if not alice_accepts(bundle, sign_prekeys(fake)):
        return Outcome(False, "Alice refused the bundle. The attacker did not have SIGN_B, so the signatures on its prekeys were not valid for Bob's signing key.")
    message, _ = alice_writes(alice, bundle)
    # EK_A of the recorded session does not help: Alice makes a new one for every session.
    private_keys = {name: fake[name]["private"] for name in ("SPK_B", "OPK_B")}
    private_keys.update({name: {"IK_A": alice, **bob}[name]["private"] for name in opened if name in ("IK_A", "IK_B")})
    success, missing = open_message(message, private_keys, kem_open(fake["PQOPK_B"]["private"], message["ciphertext"]))
    if success:
        return Outcome(True, "Alice accepted the bundle that the attacker signed with SIGN_B, and with IK_B and its own prekeys the attacker opened her message.")
    return Outcome(False, f"Alice accepted the bundle, but the attacker did not have IK_B. It could not compute {', '.join(missing)}, so her message stayed closed.")


def create_game(exercise, cases=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    cases = cases or draw_cases()
    return Game(RULES, Round({"cases": cases}, [f"attacker {number}" for number in range(1, len(cases) + 1)],
                             lambda: [run_case(case) for case in cases]))
