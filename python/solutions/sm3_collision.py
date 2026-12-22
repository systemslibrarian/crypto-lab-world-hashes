def build_input(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    label, budget = info["label"], info["budget"]

    # Every truncated digest seen so far, with the input that gave it.
    seen = {}
    for start in range(0, budget, 500):
        # 500 new inputs: the label, then a counter as 4 bytes. All of them are different.
        inputs = [label + counter.to_bytes(4, "big") for counter in range(start, start + 500)]
        digests = oracle.hash(inputs)
        for message, digest in zip(inputs, digests):
            # Compare the new digest with ALL earlier ones, not with one fixed digest.
            # After k inputs there are k * (k - 1) / 2 pairs that can match, so the first
            # match comes after about the square root of 2 ** 24 inputs, not after 2 ** 24.
            if digest in seen:
                return seen[digest], message
            seen[digest] = message

    # Not reached in practice: 20,000 inputs without a match happen about once in 151,000 games.
    # These two inputs were hashed but do not match, so the game is lost.
    return label + (0).to_bytes(4, "big"), label + (1).to_bytes(4, "big")
