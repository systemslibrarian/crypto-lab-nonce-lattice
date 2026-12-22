def recover(oracle) -> bytes:
    info = oracle.info()
    print("Known top bits of every nonce:", info["leaked_bits"])

    # TODO: first write down how often you expect to win against this signer, and why.
    # Then replace this whole program with your program from the first exercise, and run it.
    return bytes(32)
