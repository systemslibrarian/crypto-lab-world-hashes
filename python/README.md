# World Hashes Python kit

This kit plays the same game as the
[Challenge tab on the page](https://systemslibrarian.github.io/crypto-lab-world-hashes/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/sm3_collision.py` and read it. It hashes two inputs and prints what came back.
2. Run it. Its two inputs almost never match, so it wins no games yet.

   ```sh
   python3 run_game.py starters/sm3_collision.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

The game cuts every SM3 digest down to its first 24 bits (3 bytes): the truncated digest. There
are 16,777,216 possible truncated digests, so two different inputs can share one.

| Your program receives | It must return |
| --- | --- |
| `oracle.info()["label"]`, 8 random bytes, and `oracle.info()["budget"]`, 20,000 | two different inputs (bytes) with the same truncated digest |

`oracle.hash(inputs)` takes a list of up to 1,000 inputs and returns a list with the truncated
digest of each one, in the same order. Every input costs one hash: 20,000 hashes in one game, and
at most 200 calls. An input has at most 32 bytes.

You win a game when your two inputs are different, both start with this game's label, both went
through `oracle.hash` in this game, and their truncated digests are equal. The label is new in every
game, so a collision from an earlier game does not count. Going over a limit, or returning the
wrong type, stops the run with an error.

Use only `oracle.hash` to compute digests. Your own Python may have SM3 too, but the game does not
count hashes that it did not compute. Then the number of hashes in the result says nothing about
your search, and you cannot compare it with the birthday expectation.

`run_game.py` prints what happened in each game, with the hash number of the first match and the
birthday expectation of 5,134 hashes. The birthday expectation is the average number of hashes until
two different inputs have the same truncated digest. Then it prints your success rate with a 95%
interval. Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

Theory says what to expect: a search that compares every new truncated digest with all earlier
ones loses only 1 game in 151,006. A search that compares every new one with the first one only
wins about 1 game in 839.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the game, its rules and its limits.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: SM3 written in plain Python, and small helper functions. You do not need to read it.
  When your Python's `hashlib` has SM3, the kit uses that instead, because it is faster.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The 24-bit truncation is what makes this search possible. The full SM3 digest has 256 bits, and
the same method would need about 2^128 hashes to find a collision on it.
