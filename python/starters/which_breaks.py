def predict(scenario) -> list[bool]:
    info = scenario.info()
    answers = []

    for number, case in enumerate(info["cases"], 1):
        print(number, case["goal"], "| private keys:", case["curve_break"], "| lattice break:", case["lattice_break"])
        print("   DH values:", case["dh_values"])

        # TODO: decide whether this attacker succeeds.
        # What does it need when the goal is "read"? What does it need when the goal is "impersonate"?
        answers.append(False)

    # One answer for each attacker, in this order: True if it succeeds.
    # For now this says that every attacker fails.
    return answers
