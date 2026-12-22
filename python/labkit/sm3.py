"""SM3, the Chinese national hash function, in plain Python.

You do not need to read this file to do the exercise. It follows draft-sca-cfrg-sm3-02,
sections 4 and 5, which describe the same algorithm as GB/T 32905-2016, and it is checked
against the two examples in appendix A of that draft. It is for this classroom game only:
real programs should use a maintained, reviewed library.

When the hashlib of your Python offers SM3 (many builds with OpenSSL do), digest() uses it,
because it is much faster. It gives the same digests.
"""

import hashlib
import struct

__all__ = ["digest", "pure_python_digest", "FAST"]

IV = (0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600, 0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E)
MASK = 0xFFFFFFFF
# Example 1 in appendix A of the draft: the digest of "abc".
ABC_DIGEST = "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"


def _rotl(word, places):
    places %= 32
    return ((word << places) | (word >> (32 - places))) & MASK


def _p0(word):
    return word ^ _rotl(word, 9) ^ _rotl(word, 17)


def _p1(word):
    return word ^ _rotl(word, 15) ^ _rotl(word, 23)


# T_j <<< (j mod 32), the round constants as the compression function uses them (sections 4.2 and 5.3.3).
_ROUND_CONSTANTS = [_rotl(0x79CC4519 if j < 16 else 0x7A879D8A, j % 32) for j in range(64)]


def _compress(state, block):
    """The compression function CF with the message expansion ME (sections 5.3.2 and 5.3.3)."""
    w = list(struct.unpack(">16I", block))
    for j in range(16, 68):
        w.append(_p1(w[j - 16] ^ w[j - 9] ^ _rotl(w[j - 3], 15)) ^ _rotl(w[j - 13], 7) ^ w[j - 6])
    a, b, c, d, e, f, g, h = state
    for j in range(64):
        a12 = _rotl(a, 12)
        ss1 = _rotl((a12 + e + _ROUND_CONSTANTS[j]) & MASK, 7)
        ss2 = ss1 ^ a12
        if j < 16:
            ff = a ^ b ^ c
            gg = e ^ f ^ g
        else:
            ff = (a & b) | (a & c) | (b & c)
            gg = (e & f) | (~e & g)
        tt1 = (ff + d + ss2 + (w[j] ^ w[j + 4])) & MASK  # W'_j = W_j xor W_{j + 4}
        tt2 = (gg + h + ss1 + w[j]) & MASK
        d, c, b, a = c, _rotl(b, 9), a, tt1
        h, g, f, e = g, _rotl(f, 19), e, _p0(tt2)
    return tuple(new ^ old for new, old in zip((a, b, c, d, e, f, g, h), state))


def pure_python_digest(data):
    """The 32-byte SM3 digest of data, computed step by step in Python."""
    data = bytes(data)
    # Padding (section 5.2): a 1 bit, zero bits up to 448 mod 512, then the length in bits as 64 bits.
    padded = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + (8 * len(data)).to_bytes(8, "big")
    state = IV
    for start in range(0, len(padded), 64):
        state = _compress(state, padded[start:start + 64])
    return struct.pack(">8I", *state)


def _from_hashlib():
    """hashlib's SM3, when this Python has it and it gives the published digest of "abc"."""
    try:
        if hashlib.new("sm3", b"abc").hexdigest() == ABC_DIGEST:
            return lambda data: hashlib.new("sm3", data).digest()
    except ValueError:
        pass
    return None


_HASHLIB = _from_hashlib()
FAST = _HASHLIB is not None


def digest(data):
    """The 32-byte SM3 digest of data."""
    return _HASHLIB(bytes(data)) if FAST else pure_python_digest(data)
