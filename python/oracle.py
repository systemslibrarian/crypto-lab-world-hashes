"""The World Hashes collision game: SM3 digests cut down to their first 24 bits.

Every game draws a new random label of 8 bytes. Find two different inputs that both start with
the label and whose truncated digests are equal. oracle.hash computes the truncated digests for
you and counts them: one game allows 20,000 hashes.

This file is a separate Python version of the game on the page. It uses only the Python
standard library and labkit/sm3.py.
"""

import math
import secrets
from collections import namedtuple

from labkit import sm3

EXERCISES = ("sm3-collision",)
TRUNCATED_BITS = 24
HASH_BUDGET = 20_000
MAX_INPUTS_PER_CALL = 1_000
MAX_HASH_CALLS = 200
MAX_INPUT_BYTES = 32
LABEL_BYTES = 8
INFO_LIMIT = 8
POSSIBLE_DIGESTS = 2**TRUNCATED_BITS
# sqrt(pi/2 * 2^24), the average number of hashes before the first match: 5,134.
BIRTHDAY_EXPECTATION = round(math.sqrt(math.pi / 2 * POSSIBLE_DIGESTS))

Result = namedtuple("Result", "won title detail record")


def truncated_digest(data):
    """The first 24 bits of the SM3 digest of data, as 3 bytes."""
    return sm3.digest(data)[:TRUNCATED_BITS // 8]


def _kind(value):
    """Name a value the way the page names it."""
    if value is None:
        return "None"
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "one bytes value"
    if isinstance(value, (list, tuple)):
        return "a list"
    if isinstance(value, str):
        return "text"
    if isinstance(value, bool):
        return "True or False"
    if isinstance(value, (int, float)):
        return "a number"
    if isinstance(value, dict):
        return "a dictionary"
    return f"a {type(value).__name__}"


def read_input(value, name):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes, but it is {_kind(value)}.")
    value = bytes(value)
    if len(value) > MAX_INPUT_BYTES:
        raise ValueError(f"{name} has {len(value):,} bytes. An input may have at most {MAX_INPUT_BYTES} bytes.")
    return value


def read_inputs(argument):
    """The list a program sends to oracle.hash."""
    if not isinstance(argument, (list, tuple)):
        raise TypeError(
            "oracle.hash needs a list of inputs, for example oracle.hash([input_a, input_b]), "
            f"but it received {_kind(argument)}."
        )
    if not argument:
        raise ValueError("oracle.hash needs at least one input in its list.")
    if len(argument) > MAX_INPUTS_PER_CALL:
        raise ValueError(
            f"One call of oracle.hash takes at most {MAX_INPUTS_PER_CALL:,} inputs, but this list has "
            f"{len(argument):,}. Send several shorter lists."
        )
    return [read_input(value, f"Input number {number:,} in the list") for number, value in enumerate(argument, 1)]


def read_answer(answer):
    """The two inputs that build_input returns."""
    if not isinstance(answer, (list, tuple)) or len(answer) != 2:
        if isinstance(answer, (list, tuple)):
            returned = f"{len(answer):,} {'value' if len(answer) == 1 else 'values'}"
        else:
            returned = _kind(answer)
        raise TypeError(
            f"build_input(oracle) must return two inputs, for example return input_a, input_b, but it returned {returned}."
        )
    return read_input(answer[0], "Input A"), read_input(answer[1], "Input B")


def first_match(hashed):
    """The hash numbers of the first two different inputs with the same truncated digest, or None."""
    seen = {}
    for number, (message, short) in enumerate(hashed, 1):
        if short not in seen:
            seen[short] = (message, number)
        elif seen[short][0] != message:
            return seen[short][1], number
    return None


def _work(hashed, returned_pair_matches):
    count = len(hashed)
    work = f"In this game, oracle.hash computed {count:,} {'hash' if count == 1 else 'hashes'}"
    expectation = f"The birthday expectation is {BIRTHDAY_EXPECTATION:,} hashes."
    match = first_match(hashed)
    if match is None:
        return f"{work}, and no two different inputs got the same truncated digest. {expectation}"
    earlier, later = match
    if returned_pair_matches:
        return f"{work}, and the first match came at hash number {later:,}. {expectation}"
    return f"{work}. Two of your inputs do match: hash number {earlier:,} and hash number {later:,}. {expectation}"


def _which(a, b):
    if a and b:
        return "Input A and input B do"
    return "Input A does" if a else "Input B does"


def judge(input_a, input_b, label, hashed):
    """Check the two inputs, and name the first condition that failed.

    hashed lists every (input, truncated digest) that oracle.hash computed in this game, in order.
    """
    known = {message for message, _ in hashed}
    short_a, short_b = truncated_digest(input_a), truncated_digest(input_b)
    full_a, full_b = sm3.digest(input_a), sm3.digest(input_b)
    labelled = (input_a.startswith(label), input_b.startswith(label))
    was_hashed = (input_a in known, input_b in known)
    checks = {
        "both_start_with_label": all(labelled),
        "inputs_differ": input_a != input_b,
        "both_were_hashed": all(was_hashed),
        "truncated_digests_match": short_a == short_b,
    }
    won = all(checks.values())
    work = _work(hashed, checks["truncated_digests_match"])
    if won:
        still = " The two full digests are still different." if full_a != full_b else ""
        title, detail = "Collision found", f"Both truncated digests are {short_a.hex()}.{still} {work}"
    elif not checks["both_start_with_label"]:
        title = "An input does not start with the label"
        detail = (f"{_which(not labelled[0], not labelled[1])} not start with this game’s label. Both inputs must start "
                  f"with the {LABEL_BYTES} bytes in oracle.info()[\"label\"]. {work}")
    elif not checks["inputs_differ"]:
        title, detail = "You returned the same input twice", f"A collision needs two different inputs. {work}"
    elif not checks["both_were_hashed"]:
        title = "You returned an input that you did not hash"
        detail = (f"{_which(not was_hashed[0], not was_hashed[1])} not appear in any list that you sent to oracle.hash "
                  f"in this game. Hash both inputs before you return them. {work}")
    else:
        title = "These two inputs do not match"
        detail = f"The truncated digest of input A is {short_a.hex()}, and that of input B is {short_b.hex()}. {work}"
    match = first_match(hashed)
    record = {
        "label": label.hex(),
        "input_a": input_a.hex(),
        "input_b": input_b.hex(),
        "truncated_digest_a": short_a.hex(),
        "truncated_digest_b": short_b.hex(),
        "full_digest_a": full_a.hex(),
        "full_digest_b": full_b.hex(),
        **checks,
        "full_digests_differ": full_a != full_b,
        "hashes_computed": len(hashed),
        "first_match_at_hash": match[1] if match else None,
        "birthday_expectation": BIRTHDAY_EXPECTATION,
        "square_root_of_possible_digests": math.isqrt(POSSIBLE_DIGESTS),
    }
    return Result(won, title, detail, record)


class Game:
    """One fresh game. Your program receives this object as `oracle`.

    As on the page, an error ends the game, even when your program catches it.
    """

    def __init__(self, exercise=EXERCISES[0], label=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._label = secrets.token_bytes(LABEL_BYTES) if label is None else bytes(label)
        self._info_calls = 0
        self._hash_calls = 0
        self._spent = 0
        self._hashed = []
        self._failure = None
        self._finished = False

    def _check_open(self):
        if self._finished or self._failure is not None:
            raise RuntimeError("This game has ended. Start a fresh game.")

    def _fail(self, error):
        self._failure = error
        raise error

    def info(self, *arguments):
        """The public facts: this game's label and its budget of hashes. Free, up to 8 calls."""
        self._check_open()
        argument = arguments[0] if len(arguments) == 1 else list(arguments)
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            self._fail(RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles."))
        if not (argument is None or (isinstance(argument, (list, tuple)) and not argument)):
            self._fail(TypeError("Call oracle.info() with nothing between the parentheses."))
        return {"label": self._label, "budget": HASH_BUDGET}

    def hash(self, *arguments):
        """The truncated digest (3 bytes) of every input in the list. Each input costs one hash."""
        self._check_open()
        argument = arguments[0] if len(arguments) == 1 else list(arguments)
        try:
            inputs = read_inputs(argument)
        except (TypeError, ValueError) as error:
            self._fail(error)
        self._spent += len(inputs)
        if self._spent > HASH_BUDGET:
            self._fail(RuntimeError(
                f"Over budget: this game allows {HASH_BUDGET} queries in total, and this call to oracle.hash with "
                f"{len(inputs)} {'input' if len(inputs) == 1 else 'inputs'} brings your total to {self._spent}. "
                "The game ends as an error, never a win."
            ))
        self._hash_calls += 1
        if self._hash_calls > MAX_HASH_CALLS:
            self._fail(RuntimeError(
                f"One game allows {MAX_HASH_CALLS} calls of oracle.hash. Put many inputs into one list, up to "
                f"{MAX_INPUTS_PER_CALL:,}, instead of sending them one by one."
            ))
        digests = [truncated_digest(message) for message in inputs]
        self._hashed.extend(zip(inputs, digests))
        return digests

    def finish(self, answer):
        if self._failure is not None:
            raise self._failure
        self._check_open()
        self._finished = True
        input_a, input_b = read_answer(answer)
        return judge(input_a, input_b, self._label, self._hashed)


def create_game(exercise):
    return Game(exercise)
