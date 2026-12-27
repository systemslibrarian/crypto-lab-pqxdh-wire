"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game
from labkit import curve25519

ATTACKERS = json.loads((ROOT / "fixtures" / "attackers.json").read_text(encoding="utf-8"))["cases"]


class PqxdhWireTests(FrameChecks, unittest.TestCase):
    EXERCISE = "which-breaks"
    SOLUTION = STARTER = "which_breaks.py"
    # This program thinks that a DH value needs both private keys of its pair.
    CONTROL = ("a in opened or b in opened", "a in opened and b in opened")
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_attackers_worked_out_by_hand_are_reproduced(self):
        cases, right = [one["case"] for one in ATTACKERS], [one["succeeds"] for one in ATTACKERS]
        for one in ATTACKERS:
            with self.subTest(one["why"]):
                self.assertEqual(oracle.run_case(one["case"]).answer, one["succeeds"])
                self.assertEqual(oracle.read_case(one["case"])[0], one["succeeds"])
        game = oracle.create_game(self.EXERCISE, cases)
        self.assertEqual(self.program()(run_game.open_oracle(game)[0]), right)

    def test_every_game_makes_sense_and_all_answers_are_equally_likely(self):
        answers = Counter()
        for _ in range(800):
            cases = oracle.draw_cases()
            self.assertEqual(Counter(case["goal"] for case in cases), {"read": 4, "impersonate": 4})
            for case in cases:
                exists = {"SIGN_B"} | {name for pair in case["dh_values"] for name in pair}
                self.assertTrue(set(case["curve_break"]) <= exists)
                self.assertIn(case["dh_values"], (oracle.DH_VALUES, oracle.DH_VALUES[:3]))
            right, *careless = zip(*map(oracle.read_case, cases))
            self.assertNotIn(right, careless)
            answers[right] += 1
        # C(8,3) + C(8,4) = 126 lists, 6.3 games each on average. 2.5 is about one deviation.
        self.assertTrue(all(sum(right) in (3, 4) for right in answers))
        self.assertGreater(len(answers), 112)
        self.assertLess(max(answers.values()), 30)

    def test_the_paper_answer_and_the_real_attack_agree(self):
        for _ in range(6):
            for case in oracle.draw_cases():
                self.assertEqual(oracle.run_case(case).answer, oracle.read_case(case)[0], case)

    def test_x25519_and_hkdf_give_the_published_values(self):
        # RFC 7748, sections 5.2 and 6.1.
        self.assertEqual(curve25519.x25519(bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                                           bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")).hex(),
                         "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        alice = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        bobs_public = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        self.assertEqual(curve25519.x25519(alice, bobs_public).hex(), "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        # HKDF with SHA-512 on the inputs of RFC 5869, test case 1. The value was computed with OpenSSL.
        self.assertEqual(oracle.hkdf_sha512(b"\x0b" * 22, bytes(range(0xF0, 0xFA)), 42, bytes(range(13))).hex(), "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb")

    def test_a_signature_and_a_sealed_text_belong_to_their_keys(self):
        first, second = curve25519.new_key_pair(), curve25519.new_key_pair()
        signature = curve25519.sign(first["private"], b"a prekey")
        self.assertTrue(curve25519.verify(first["public"], b"a prekey", signature))
        self.assertFalse(curve25519.verify(second["public"], b"a prekey", signature))
        self.assertFalse(curve25519.verify(first["public"], b"another prekey", signature))
        sealed = oracle.seal(bytes(32), b"a text that is longer than one block of thirty-two bytes", b"names")
        self.assertEqual(oracle.unseal(bytes(32), sealed, b"names"), b"a text that is longer than one block of thirty-two bytes")
        self.assertIsNone(oracle.unseal(bytes(31) + b"\x01", sealed, b"names"))
        self.assertIsNone(oracle.unseal(bytes(32), sealed, b"other names"))


if __name__ == "__main__":
    unittest.main()
