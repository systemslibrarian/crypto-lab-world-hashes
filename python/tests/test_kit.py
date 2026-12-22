"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import helpers, sm3  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "sm3-collision.json").read_text(encoding="utf-8"))
SEARCH = FIXTURE["search"]
MATCH = SEARCH["first_match"]
LABEL = bytes.fromhex(SEARCH["label_hex"])
INPUT_A, INPUT_B = bytes.fromhex(MATCH["input_a_hex"]), bytes.fromhex(MATCH["input_b_hex"])
SOLUTION = (ROOT / "solutions" / "sm3_collision.py").read_text(encoding="utf-8")
# The control is the solution without its key idea: it remembers only the first digest.
CONTROL = SOLUTION.replace("            seen[digest] = message", "            seen = seen or {digest: message}")
EXPECTATION = "The birthday expectation is 5,134 hashes."


def numbered(counter, label=LABEL):
    """The input rule of the fixture: the label, then a counter as 4 bytes."""
    return label + counter.to_bytes(4, "big")


def program(source):
    """Compile a program the way run_game.py does, with the same helpers in scope."""
    namespace = {"__name__": "__student__"}
    namespace.update({name: getattr(helpers, name) for name in helpers.__all__})
    exec(compile(source, "<program>", "exec"), namespace)
    return namespace["build_input"]


def quietly(build_input, game):
    """Run a program without letting its print() calls fill the test output."""
    with contextlib.redirect_stdout(io.StringIO()):
        return build_input(game)


def play(hashed, answer, label=LABEL):
    game = oracle.Game(label=label)
    if hashed:
        game.hash(list(hashed))
    return game.finish(answer)


class Sm3Tests(unittest.TestCase):
    def test_published_examples_and_openssl_digests_are_reproduced(self):
        for example in FIXTURE["published_examples"]:
            message = bytes.fromhex(example["message_hex"])
            self.assertEqual(sm3.pure_python_digest(message).hex(), example["digest_hex"])
            self.assertEqual(sm3.digest(message).hex(), example["digest_hex"])
        for name in ("a", "b"):
            message = bytes.fromhex(MATCH[f"input_{name}_hex"])
            self.assertEqual(sm3.pure_python_digest(message).hex(), MATCH[f"digest_{name}_hex"])
        truncated = [sm3.pure_python_digest(numbered(counter))[:3].hex() for counter in range(4)]
        self.assertEqual(truncated, SEARCH["first_truncated_digests_hex"])

    def test_the_fast_path_gives_the_same_digests_across_block_lengths(self):
        for length in (0, 1, 55, 56, 63, 64, 65, 119, 120, 128, 200):
            message = os.urandom(length)
            self.assertEqual(sm3.digest(message), sm3.pure_python_digest(message), length)


class GameTests(unittest.TestCase):
    def test_constants_and_what_info_discloses(self):
        self.assertEqual((oracle.TRUNCATED_BITS, oracle.HASH_BUDGET), (24, 20_000))
        self.assertEqual((oracle.MAX_INPUTS_PER_CALL, oracle.MAX_HASH_CALLS, oracle.MAX_INPUT_BYTES), (1_000, 200, 32))
        self.assertEqual((oracle.LABEL_BYTES, oracle.INFO_LIMIT), (8, 8))
        self.assertEqual(oracle.BIRTHDAY_EXPECTATION, FIXTURE["odds"]["birthday_expectation"])
        self.assertEqual(oracle.Game(label=LABEL).info(), {"label": LABEL, "budget": 20_000})
        labels = {oracle.create_game("sm3-collision").info()["label"] for _ in range(20)}
        self.assertEqual(len(labels), 20)
        self.assertTrue(all(len(label) == 8 for label in labels))

    def test_the_first_match_is_where_openssl_found_it(self):
        game = oracle.Game(label=LABEL)
        answer = quietly(program(SOLUTION), game)
        self.assertEqual(answer, (INPUT_A, INPUT_B))
        result = game.finish(answer)
        self.assertTrue(result.won)
        self.assertEqual(result.record["first_match_at_hash"], MATCH["hash_number"])
        self.assertEqual(result.record["truncated_digest_a"], MATCH["truncated_digest_hex"])
        self.assertEqual((result.record["full_digest_a"], result.record["full_digest_b"]), (MATCH["digest_a_hex"], MATCH["digest_b_hex"]))

    def test_the_control_loses_although_its_inputs_contain_a_match(self):
        self.assertIn("seen = seen or {digest: message}", CONTROL)
        self.assertEqual(SEARCH["later_inputs_that_match_input_0"], 0)
        game = oracle.Game(label=LABEL)
        result = game.finish(quietly(program(CONTROL), game))
        self.assertFalse(result.won)
        self.assertEqual(result.title, "These two inputs do not match")
        self.assertIn(f"Two of your inputs do match: hash number 1,235 and hash number {MATCH['hash_number']:,}.", result.detail)
        self.assertEqual(result.record["hashes_computed"], 20_000)

    def test_each_win_condition_matters_on_its_own(self):
        def checks(hashed, answer, label=LABEL):
            record = play(hashed, answer, label).record
            names = ("both_start_with_label", "inputs_differ", "both_were_hashed", "truncated_digests_match")
            return [record[name] for name in names]

        other = numbered(1)
        self.assertEqual(checks([INPUT_A, INPUT_B], (INPUT_A, INPUT_B)), [True] * 4)
        self.assertTrue(play([INPUT_A, INPUT_B], (INPUT_A, INPUT_B)).won)
        stored = bytes([LABEL[0] ^ 1]) + LABEL[1:]
        self.assertEqual(checks([INPUT_A, INPUT_B], (INPUT_A, INPUT_B), stored), [False, True, True, True])
        self.assertEqual(checks([INPUT_A, INPUT_B], (INPUT_A, INPUT_A)), [True, False, True, True])
        self.assertEqual(checks([INPUT_A], (INPUT_A, INPUT_B)), [True, True, False, True])
        self.assertEqual(checks([INPUT_A, other], (INPUT_A, other)), [True, True, True, False])
        for hashed, answer, label in (
            ([INPUT_A, INPUT_B], (INPUT_A, INPUT_B), stored),
            ([INPUT_A, INPUT_B], (INPUT_A, INPUT_A), LABEL),
            ([INPUT_A], (INPUT_A, INPUT_B), LABEL),
            ([INPUT_A, other], (INPUT_A, other), LABEL),
        ):
            self.assertFalse(play(hashed, answer, label).won)

    def test_every_explanation_matches_the_page(self):
        other = numbered(1)
        cases = (
            ([INPUT_A, other, INPUT_B], (INPUT_A, INPUT_B), LABEL, "Collision found",
             "Both truncated digests are 64ec59. The two full digests are still different. In this game, oracle.hash "
             f"computed 3 hashes, and the first match came at hash number 3. {EXPECTATION}"),
            ([INPUT_A, INPUT_B], (INPUT_A, INPUT_B), bytes(range(1, 9)), "An input does not start with the label",
             "Input A and input B do not start with this game’s label. Both inputs must start with the 8 bytes in "
             "oracle.info()[\"label\"]. In this game, oracle.hash computed 2 hashes, and the first match came at hash "
             f"number 2. {EXPECTATION}"),
            ([INPUT_A, INPUT_B], (INPUT_A, INPUT_A), LABEL, "You returned the same input twice",
             "A collision needs two different inputs. In this game, oracle.hash computed 2 hashes, and the first match "
             f"came at hash number 2. {EXPECTATION}"),
            ([INPUT_A], (INPUT_A, INPUT_B), LABEL, "You returned an input that you did not hash",
             "Input B does not appear in any list that you sent to oracle.hash in this game. Hash both inputs before you "
             "return them. In this game, oracle.hash computed 1 hash, and no two different inputs got the same truncated "
             f"digest. {EXPECTATION}"),
            ([INPUT_A, other], (INPUT_A, other), LABEL, "These two inputs do not match",
             "The truncated digest of input A is 64ec59, and that of input B is 3caaf1. In this game, oracle.hash "
             f"computed 2 hashes, and no two different inputs got the same truncated digest. {EXPECTATION}"),
            ([other, INPUT_A, INPUT_B], (other, INPUT_B), LABEL, "These two inputs do not match",
             "The truncated digest of input A is 3caaf1, and that of input B is 64ec59. In this game, oracle.hash "
             f"computed 3 hashes. Two of your inputs do match: hash number 2 and hash number 3. {EXPECTATION}"),
        )
        for hashed, answer, label, title, detail in cases:
            result = play(hashed, answer, label)
            self.assertEqual((result.title, result.detail), (title, detail))
        self.assertTrue(play([INPUT_A], (INPUT_A, b"x")).detail.startswith("Input B does not start"))
        self.assertTrue(play([INPUT_A], (b"x", INPUT_A)).detail.startswith("Input A does not start"))

    def test_hashing_one_input_twice_is_no_match_and_every_input_counts(self):
        game = oracle.Game(label=LABEL)
        game.hash([INPUT_A, INPUT_A, numbered(1)])
        game.hash(INPUT_A, INPUT_B)  # two arguments arrive as one list, as on the page
        record = game.finish([INPUT_A, INPUT_B]).record
        self.assertEqual((record["hashes_computed"], record["first_match_at_hash"]), (5, 5))

    def test_wrong_answers_and_wrong_lists_stop_the_game(self):
        for answer, words in (
            (7, "but it returned a number."),
            (INPUT_A, "but it returned one bytes value."),
            ("text", "but it returned text."),
            (None, "but it returned None."),
            (True, "but it returned True or False."),
            ({"a": INPUT_A}, "but it returned a dictionary."),
            ((INPUT_A,), "but it returned 1 value."),
            ((INPUT_A, INPUT_B, INPUT_A), "but it returned 3 values."),
            ((INPUT_A, "text"), "Input B must be bytes, but it is text."),
            ((INPUT_A, bytes(33)), "Input B has 33 bytes. An input may have at most 32 bytes."),
        ):
            with self.assertRaises((TypeError, ValueError)) as caught:
                oracle.Game(label=LABEL).finish(answer)
            self.assertIn(words, str(caught.exception))
        for argument, words in (
            ((INPUT_A,), "needs a list of inputs, for example oracle.hash([input_a, input_b]), but it received one bytes value."),
            ((5,), "but it received a number."),
            ((), "needs at least one input in its list."),
            (([INPUT_A, 3],), "Input number 2 in the list must be bytes, but it is a number."),
            (([bytes(33)],), "Input number 1 in the list has 33 bytes."),
            (([INPUT_A] * 1_001,), "takes at most 1,000 inputs, but this list has 1,001. Send several shorter lists."),
        ):
            game = oracle.Game(label=LABEL)
            with self.assertRaises((TypeError, ValueError)) as caught:
                game.hash(*argument)
            self.assertIn(words, str(caught.exception))
        with self.assertRaises(TypeError) as caught:
            oracle.Game(label=LABEL).info("please")
        self.assertIn("Call oracle.info() with nothing between the parentheses.", str(caught.exception))

    def test_limits_stop_the_game_and_a_caught_error_still_ends_it(self):
        game = oracle.Game(label=LABEL)
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()

        game = oracle.Game(label=LABEL)
        # The budget is counted before anything is hashed, so a stand-in digest keeps this test fast.
        with mock.patch.object(oracle, "truncated_digest", lambda message: bytes(3)):
            for start in range(0, oracle.HASH_BUDGET, 1_000):
                game.hash([numbered(counter) for counter in range(start, start + 1_000)])
            with self.assertRaisesRegex(RuntimeError, "Over budget: this game allows 20000 queries in total, and this call to oracle.hash with 1 input brings your total to 20001"):
                game.hash([INPUT_A])

        game = oracle.Game(label=LABEL)
        for counter in range(oracle.MAX_HASH_CALLS):
            game.hash([numbered(counter)])
        with self.assertRaisesRegex(RuntimeError, "One game allows 200 calls of oracle.hash"):
            game.hash([INPUT_A])
        with self.assertRaisesRegex(RuntimeError, "One game allows 200 calls"):
            game.finish((INPUT_A, INPUT_B))  # the first error ends the game, even when it was caught
        with self.assertRaisesRegex(RuntimeError, "This game has ended"):
            game.info()


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_fresh_games_and_the_starter_does_not(self):
        start = run_game.load_program(ROOT / "solutions" / "sm3_collision.py")
        for _ in range(2):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(run_game.play(start(), "sm3-collision").won)
        starter = run_game.load_program(ROOT / "starters" / "sm3_collision.py")
        game = oracle.Game(label=LABEL)
        result = game.finish(quietly(starter(), game))
        self.assertEqual((result.won, result.record["hashes_computed"]), (False, 2))

    def test_the_program_sees_only_the_oracle_and_a_caught_error_still_ends_the_game(self):
        oracle_view, _ = run_game.open_oracle(oracle.Game(label=LABEL))
        self.assertEqual(sorted(name for name in dir(type(oracle_view)) if not name.startswith("_")), ["hash", "info"])
        # As on the page: the first broken rule ends the game, even when the program catches it.
        caught = SOLUTION.replace("    info = oracle.info()\n", "    try:\n        oracle.hash([])\n    except ValueError:\n        pass\n    info = oracle.info()\n", 1)
        self.assertNotEqual(caught, SOLUTION)
        with self.assertRaisesRegex(ValueError, "needs at least one input"):
            with contextlib.redirect_stdout(io.StringIO()):
                run_game.play(program(caught), "sm3-collision")

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, line in (("solutions", "sm3-collision: 1/1 wins"), ("starters", "sm3-collision: 0/1 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "sm3_collision.py"), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
