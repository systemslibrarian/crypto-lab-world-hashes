def build_input(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    label = info["label"]
    print("this game's label:", label.hex())
    print("hashes you may use:", info["budget"])

    # Two inputs that start with the label. An input may have at most 32 bytes.
    input_a = label + b"A"
    input_b = label + b"B"

    # oracle.hash takes a list of inputs and returns a list of truncated digests,
    # one for each input, in the same order. Each one is 3 bytes: the first 24 bits.
    digests = oracle.hash([input_a, input_b])
    print("truncated digest of input A:", digests[0].hex())
    print("truncated digest of input B:", digests[1].hex())

    # TODO: hash many more inputs that start with the label, and find two different
    # inputs whose truncated digests are equal. Return those two inputs.
    # For now this returns two inputs that almost never match.
    return input_a, input_b
