def predict(scenario) -> list[bool]:
    answers = []
    for case in scenario.info()["cases"]:
        opened = case["curve_break"]  # the attacker has the private keys of these public keys
        if case["goal"] == "read":
            # Either private key of a pair gives the DH value, as it does for Alice and for Bob.
            every_dh = all(a in opened or b in opened for a, b in case["dh_values"])
            # All secrets go into one key, so the post-quantum secret is needed as well.
            answers.append(every_dh and case["lattice_break"])
        else:
            # The bundle must carry valid signatures of Bob, and DH2 needs his identity key IK_B.
            # The attacker makes all other keys itself, so the lattice break does not matter.
            answers.append("SIGN_B" in opened and "IK_B" in opened)
    return answers
