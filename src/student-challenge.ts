import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import solution from '../python/solutions/sm3_collision.py?raw';
import starter from '../python/starters/sm3_collision.py?raw';
import {
  BIRTHDAY_EXPECTATION,
  BIRTHDAY_SEARCH_LOSES_ONE_GAME_IN,
  HASH_BUDGET,
  INFO_LIMIT,
  LABEL_BYTES,
  MAX_HASH_CALLS,
  MAX_INPUTS_PER_CALL,
  MAX_INPUT_BYTES,
  ONE_FIXED_INPUT_WINS_ONE_GAME_IN,
  POSSIBLE_DIGESTS,
  TRUNCATED_BITS,
  count,
  createSm3CollisionChallenge,
  type CollisionAnswer,
} from './challenge/sm3-collision';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return []; }';

const SQUARE_ROOT = count(Math.sqrt(POSSIBLE_DIGESTS));

const API_HINT =
  `def build_input(oracle) -> tuple[bytes, bytes]. oracle.info() returns a dictionary with "label", ${LABEL_BYTES} random bytes, and "budget", the number of hashes this game allows. oracle.hash(inputs) takes a list of up to ${count(MAX_INPUTS_PER_CALL)} inputs and returns a list with one truncated digest for each input: 3 bytes, the first ${TRUNCATED_BITS} bits of its SM3 digest.`;

/** The shared quick reference says that build_input() returns bytes. In this lab it returns two inputs. */
const QUICK_REFERENCE =
  'In this lab, <code>build_input(oracle)</code> returns two inputs as bytes, for example <code>return input_a, input_b</code>. <code>label + b"A"</code> is one input that starts with the label, and <code>label + (7).to_bytes(4, "big")</code> is the input with number 7.';

const SUCCESS =
  `Success is the share of fresh games you won. A game counts as won only when your two different inputs both start with the game’s label, both went through oracle.hash in that game, and have the same ${TRUNCATED_BITS}-bit truncated digest. The result is about SM3 cut down to ${TRUNCATED_BITS} bits in this lab. It says nothing about the full 256-bit SM3 digest.`;

export const sm3Collision: StudentExercise<CollisionAnswer> = {
  id: 'sm3-collision',
  label: `Find a collision on SM3 cut down to ${TRUNCATED_BITS} bits`,
  description:
    `SM3 is the Chinese national hash function from Exhibit 1, with a 256-bit digest. This game keeps only the first ${TRUNCATED_BITS} bits of every digest. That is the truncated digest, and two different inputs can share it.`,
  inputHint:
    `Return two inputs as bytes, for example return input_a, input_b. Each input starts with the label and has at most ${MAX_INPUT_BYTES} bytes.`,
  apiHint: API_HINT,
  metric: { kind: 'build', explanation: SUCCESS },
  card: {
    construction:
      `The SM3 function from Exhibit 1 hashes each input, and the game keeps the first ${TRUNCATED_BITS} bits of the digest. So there are ${count(POSSIBLE_DIGESTS)} possible truncated digests. Python in this page has no SM3, so oracle.hash computes the truncated digests for you and counts them.`,
    game:
      'Every game draws a new random label. Hash inputs that start with the label, find two different inputs with the same truncated digest, and return them.',
    budget:
      `oracle.info() is free, up to ${INFO_LIMIT} calls. oracle.hash costs one hash for each input in its list: ${count(HASH_BUDGET)} hashes in one game, at most ${count(MAX_INPUTS_PER_CALL)} inputs in one call and at most ${MAX_HASH_CALLS} calls. You return one pair of inputs per game.`,
    predict:
      'Before you run anything: about how many hashes will you need before the first match? And how often would you win if you compared every new truncated digest with the first one only?',
    notes: ['A collision means two different inputs with the same digest. Hashing one input twice is not a collision. The birthday expectation is the average number of hashes until two different inputs have the same truncated digest.'],
    links: [
      {
        href: 'https://doi.org/10.17487/RFC6986',
        label: 'RFC 6986 (about Streebog, the Russian standard GOST R 34.11-2012), section 4.1: finding a second input for one given input, and finding any two inputs with the same output, are listed as two different properties',
      },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: 'Compare every new digest with all earlier ones',
    prediction:
      `Almost every game is won. Theory says that ${count(HASH_BUDGET)} hashes contain no match in 1 game out of ${count(BIRTHDAY_SEARCH_LOSES_ONE_GAME_IN)}. On average, the first match comes at hash number ${count(BIRTHDAY_EXPECTATION)}.`,
    explanation:
      `The program hashes numbered inputs that start with the label, 500 at a time, and keeps a dictionary from each truncated digest to its input. So every new digest is compared with all earlier ones. After k hashes there are k × (k − 1) / 2 pairs that can match, and each pair matches with a chance of 1 in ${count(POSSIBLE_DIGESTS)}. That is why the first match comes after about √(π/2 · 2^${TRUNCATED_BITS}) ≈ ${count(BIRTHDAY_EXPECTATION)} hashes, close to √(2^${TRUNCATED_BITS}) = ${SQUARE_ROOT}. If you compare every new digest with the first one only, each hash has a chance of 1 in ${count(POSSIBLE_DIGESTS)}, and the same budget wins about 1 game in ${count(ONE_FIXED_INPUT_WINS_ONE_GAME_IN)}. The fixed version is the full digest without the truncation. It has 2^256 possible values, so the same search would need about 2^128 hashes, and the game shows that your two inputs still have different full digests.`,
  },
  createGame: () => createSm3CollisionChallenge(),
};

export function mountWorldHashesChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [sm3Collision],
    kind: 'Build',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: `Find two different inputs whose SM3 digests start with the same ${TRUNCATED_BITS} bits, and compare the hashes you needed with the birthday expectation.`,
    intro:
      `In the Break it tab, the page can search for a collision on a truncated digest for you. Now you write that search yourself in Python. The game cuts every SM3 digest down to its first ${TRUNCATED_BITS} bits, so there are ${count(POSSIBLE_DIGESTS)} possible values. Your program decides which inputs to hash, and the game counts every hash.`,
    rules:
      `Every game draws a new random label of ${LABEL_BYTES} bytes, and both of your inputs must start with it. So a collision from an earlier game does not count. You win a game when your two inputs are different, both start with the label, both went through oracle.hash in that game, and their truncated digests are equal. One game allows ${count(HASH_BUDGET)} hashes. An exception, a wrong return type, a timeout or going over a limit stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new label. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows every call that your program made in the last game: the inputs you sent and the truncated digests you received. A long list shows only its first and last values.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before you run anything, write down how many hashes you expect before the first match, and how often a search that compares every new digest with the first one only would win.',
        'Run the starter without changing it. Explain why its two inputs almost never match.',
        'Write a search that compares every new truncated digest with the first one only. Run 20 games and count the wins.',
        'Change it so that every new truncated digest is compared with all earlier ones. Press “Step one” five times, or use the Python kit, and write down the hash number of the first match in each game.',
        `Compare your numbers with the birthday expectation of ${count(BIRTHDAY_EXPECTATION)} hashes, and explain why the second search needs so many fewer hashes than the first.`,
      ],
      handIn: 'Hand in your two programs, the exported results and your explanation for the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'world-hashes-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'world-hashes-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('serialized bytes')) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes('byte format on the card')) item.remove();
      }
    },
  });
}
