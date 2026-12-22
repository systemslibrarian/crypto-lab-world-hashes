/**
 * Challenge game: find two different inputs whose SM3 digests start with the same 24 bits.
 *
 * SM3 itself is not attacked. The game uses the same SM3 function as Exhibit 1 and truncates
 * every digest to its first 24 bits. That is small enough for a birthday search and far too
 * large for a search that wants to match one input chosen at the start. Every game draws a new
 * random label, and both inputs must start with it, so a collision from an earlier game is of
 * no use.
 *
 * Digests, truncation and the birthday expectation all come from the lab's real functions.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type KitLogEntry,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { expectedHashes, truncateDigest } from '../collision-search';
import { bytesToHex, computeHex } from '../hashes';

/** Every digest is truncated to this many bits, the width that "Break it" starts with. */
export const TRUNCATED_BITS = 24;
/** Hashes one game allows. Every input in a list costs one. */
export const HASH_BUDGET = 20_000;
/** Inputs that one call of oracle.hash takes. */
export const MAX_INPUTS_PER_CALL = 1_000;
/** Calls of oracle.hash that one game allows. */
export const MAX_HASH_CALLS = 200;
/** Longest input in bytes: the label and up to 24 bytes of the student's choice. */
export const MAX_INPUT_BYTES = 32;
/** Length of the random label in bytes. */
export const LABEL_BYTES = 8;
/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;

/** 16,777,216 for 24 bits. */
export const POSSIBLE_DIGESTS = 2 ** TRUNCATED_BITS;
/** The lab's own birthday expectation for this width, rounded as on the page: 5,134. */
export const BIRTHDAY_EXPECTATION = Math.round(expectedHashes(TRUNCATED_BITS));

/**
 * Theory, with every truncated digest equally likely. A search that compares each new digest with
 * all earlier ones finds no match in HASH_BUDGET different inputs in 1 game out of about 151,006.
 */
export const BIRTHDAY_SEARCH_LOSES_ONE_GAME_IN = Math.round(
  1 / Array.from({ length: HASH_BUDGET }, (_, earlier) => 1 - earlier / POSSIBLE_DIGESTS).reduce((a, b) => a * b, 1),
);
/** A search that compares every later input with the first one only wins 1 game out of about 839. */
export const ONE_FIXED_INPUT_WINS_ONE_GAME_IN = Math.round(1 / (1 - (1 - 1 / POSSIBLE_DIGESTS) ** (HASH_BUDGET - 1)));

export const count = (value: number): string => value.toLocaleString('en-US');

/** The two inputs a program returns. */
export interface CollisionAnswer {
  readonly a: Uint8Array;
  readonly b: Uint8Array;
}

/** One input that went through oracle.hash, and what came back, both as hex. */
export interface HashedInput {
  readonly input: string;
  readonly truncated: string;
}

export interface CheckedInput {
  readonly hex: string;
  /** All 256 bits of the SM3 digest. */
  readonly fullDigest: string;
  readonly truncated: string;
  readonly startsWithLabel: boolean;
  readonly wasHashed: boolean;
}

export interface CollisionEvaluation {
  readonly a: CheckedInput;
  readonly b: CheckedInput;
  /** Both inputs start with this game's random label. */
  readonly bothLabelled: boolean;
  /** The two inputs are not the same bytes. */
  readonly different: boolean;
  /** Both inputs went through oracle.hash in this game, so their hashes were counted. */
  readonly bothHashed: boolean;
  /** The two truncated digests are equal. */
  readonly match: boolean;
  readonly won: boolean;
  /** Reported, not required: the full 256-bit digests still tell the two inputs apart. */
  readonly fullDigestsDiffer: boolean;
}

/** What the program's hashes contained, whatever pair it returned. */
export interface SearchTally {
  readonly hashes: number;
  /** The first hash that repeated the truncated digest of an earlier, different input. */
  readonly firstMatch: { readonly earlier: number; readonly later: number } | null;
}

/** The first 24 bits of the lab's SM3 digest, as 3 bytes. */
export function truncatedSm3(input: Uint8Array): Uint8Array {
  const bits = truncateDigest(computeHex('sm3', input), TRUNCATED_BITS);
  return Uint8Array.of(bits >>> 16, (bits >>> 8) & 0xff, bits & 0xff);
}

/** Check the two returned inputs and state each win condition separately. */
export function evaluateCollision(
  answer: CollisionAnswer,
  label: Uint8Array,
  hashed: readonly HashedInput[],
): CollisionEvaluation {
  const known = new Set(hashed.map((entry) => entry.input));
  const check = (input: Uint8Array): CheckedInput => {
    const hex = bytesToHex(input);
    return {
      hex,
      fullDigest: computeHex('sm3', input),
      truncated: bytesToHex(truncatedSm3(input)),
      startsWithLabel: hex.startsWith(bytesToHex(label)),
      wasHashed: known.has(hex),
    };
  };
  const a = check(answer.a);
  const b = check(answer.b);

  const bothLabelled = a.startsWithLabel && b.startsWithLabel;
  const different = a.hex !== b.hex;
  const bothHashed = a.wasHashed && b.wasHashed;
  const match = a.truncated === b.truncated;
  return {
    a,
    b,
    bothLabelled,
    different,
    bothHashed,
    match,
    won: bothLabelled && different && bothHashed && match,
    fullDigestsDiffer: a.fullDigest !== b.fullDigest,
  };
}

/** Count the hashes and find the first match among them. Hashing one input twice is no match. */
export function tallySearch(hashed: readonly HashedInput[]): SearchTally {
  const seen = new Map<string, { readonly input: string; readonly number: number }>();
  for (const [index, { input, truncated }] of hashed.entries()) {
    const earlier = seen.get(truncated);
    if (earlier === undefined) seen.set(truncated, { input, number: index + 1 });
    else if (earlier.input !== input) {
      return { hashes: hashed.length, firstMatch: { earlier: earlier.number, later: index + 1 } };
    }
  }
  return { hashes: hashed.length, firstMatch: null };
}

/** Compare the work of this game with the birthday expectation, in one or two sentences. */
function explainWork(tally: SearchTally, returnedPairMatches: boolean): string {
  const work = `In this game, oracle.hash computed ${count(tally.hashes)} ${tally.hashes === 1 ? 'hash' : 'hashes'}`;
  const expectation = `The birthday expectation is ${count(BIRTHDAY_EXPECTATION)} hashes.`;
  if (!tally.firstMatch) return `${work}, and no two different inputs got the same truncated digest. ${expectation}`;
  const { earlier, later } = tally.firstMatch;
  return returnedPairMatches
    ? `${work}, and the first match came at hash number ${count(later)}. ${expectation}`
    : `${work}. Two of your inputs do match: hash number ${count(earlier)} and hash number ${count(later)}. ${expectation}`;
}

function whichInputs(a: boolean, b: boolean): string {
  if (a && b) return 'Input A and input B do';
  return a ? 'Input A does' : 'Input B does';
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainCollision(
  result: CollisionEvaluation,
  tally: SearchTally,
): { readonly title: string; readonly detail: string } {
  const { a, b } = result;
  const work = explainWork(tally, result.match);
  if (result.won) {
    const full = result.fullDigestsDiffer ? ' The two full digests are still different.' : '';
    return {
      title: 'Collision found',
      detail: `Both truncated digests are ${a.truncated}.${full} ${work}`,
    };
  }
  if (!result.bothLabelled) {
    return {
      title: 'An input does not start with the label',
      detail: `${whichInputs(!a.startsWithLabel, !b.startsWithLabel)} not start with this game’s label. Both inputs must start with the ${LABEL_BYTES} bytes in oracle.info()["label"]. ${work}`,
    };
  }
  if (!result.different) {
    return {
      title: 'You returned the same input twice',
      detail: `A collision needs two different inputs. ${work}`,
    };
  }
  if (!result.bothHashed) {
    return {
      title: 'You returned an input that you did not hash',
      detail: `${whichInputs(!a.wasHashed, !b.wasHashed)} not appear in any list that you sent to oracle.hash in this game. Hash both inputs before you return them. ${work}`,
    };
  }
  return {
    title: 'These two inputs do not match',
    detail: `The truncated digest of input A is ${a.truncated}, and that of input B is ${b.truncated}. ${work}`,
  };
}

/** Name a value the way a Python student knows it. */
function kindOf(value: unknown): string {
  if (value === null || value === undefined) return 'None';
  if (value instanceof Uint8Array) return 'one bytes value';
  if (Array.isArray(value)) return 'a list';
  if (typeof value === 'string') return 'text';
  if (typeof value === 'number') return 'a number';
  if (typeof value === 'boolean') return 'True or False';
  return 'a dictionary';
}

function readInput(value: unknown, name: string): Uint8Array {
  if (!(value instanceof Uint8Array)) throw new Error(`${name} must be bytes, but it is ${kindOf(value)}.`);
  if (value.length > MAX_INPUT_BYTES) {
    throw new Error(`${name} has ${count(value.length)} bytes. An input may have at most ${MAX_INPUT_BYTES} bytes.`);
  }
  return value;
}

/** The list a program sends to oracle.hash. */
function readInputs(raw: unknown): Uint8Array[] {
  if (!Array.isArray(raw)) {
    throw new Error(`oracle.hash needs a list of inputs, for example oracle.hash([input_a, input_b]), but it received ${kindOf(raw)}.`);
  }
  if (raw.length === 0) throw new Error('oracle.hash needs at least one input in its list.');
  if (raw.length > MAX_INPUTS_PER_CALL) {
    throw new Error(`One call of oracle.hash takes at most ${count(MAX_INPUTS_PER_CALL)} inputs, but this list has ${count(raw.length)}. Send several shorter lists.`);
  }
  return raw.map((value, index) => readInput(value, `Input number ${count(index + 1)} in the list`));
}

function readAnswer(raw: unknown): CollisionAnswer {
  if (!Array.isArray(raw) || raw.length !== 2) {
    const returned = Array.isArray(raw) ? `${count(raw.length)} ${raw.length === 1 ? 'value' : 'values'}` : kindOf(raw);
    throw new Error(`build_input(oracle) must return two inputs, for example return input_a, input_b, but it returned ${returned}.`);
  }
  return { a: readInput(raw[0], 'Input A'), b: readInput(raw[1], 'Input B') };
}

/** Every input that went through oracle.hash, in order, with the truncated digest it got. */
function hashedInputs(log: readonly KitLogEntry[]): HashedInput[] {
  return log.filter((entry) => entry.method === 'hash').flatMap((entry) => {
    const outputs = entry.output as readonly Uint8Array[];
    return (entry.input as readonly Uint8Array[]).map((input, index) => ({
      input: bytesToHex(input),
      truncated: bytesToHex(outputs[index]!),
    }));
  });
}

export interface Sm3CollisionOptions {
  /** A fixed label for tests. Real games always draw a new one. */
  readonly label?: Uint8Array;
}

/** One fresh game for the browser Challenge. */
export function createSm3CollisionChallenge(options: Sm3CollisionOptions = {}): StudentGame<CollisionAnswer> {
  const label = options.label ?? globalThis.crypto.getRandomValues(new Uint8Array(LABEL_BYTES));
  let hashCalls = 0;

  return createBudgetedGame<CollisionAnswer>({
    budget: HASH_BUDGET,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return { label, budget: HASH_BUDGET };
        },
      },
      hash: {
        counted: true,
        cost: (argument: unknown): number => readInputs(argument).length,
        run(argument: unknown): WireValue {
          hashCalls += 1;
          if (hashCalls > MAX_HASH_CALLS) {
            throw new Error(`One game allows ${MAX_HASH_CALLS} calls of oracle.hash. Put many inputs into one list, up to ${count(MAX_INPUTS_PER_CALL)}, instead of sending them one by one.`);
          }
          return readInputs(argument).map(truncatedSm3);
        },
      },
    },
    parseResult: readAnswer,
    judge(answer: CollisionAnswer, log: readonly KitLogEntry[]): KitJudgement {
      const hashed = hashedInputs(log);
      const tally = tallySearch(hashed);
      const result = evaluateCollision(answer, label, hashed);
      return {
        won: result.won,
        ...explainCollision(result, tally),
        record: {
          label: bytesToHex(label),
          input_a: result.a.hex,
          input_b: result.b.hex,
          truncated_digest_a: result.a.truncated,
          truncated_digest_b: result.b.truncated,
          full_digest_a: result.a.fullDigest,
          full_digest_b: result.b.fullDigest,
          both_start_with_label: result.bothLabelled,
          inputs_differ: result.different,
          both_were_hashed: result.bothHashed,
          truncated_digests_match: result.match,
          full_digests_differ: result.fullDigestsDiffer,
          hashes_computed: tally.hashes,
          first_match_at_hash: tally.firstMatch?.later ?? null,
          birthday_expectation: BIRTHDAY_EXPECTATION,
          square_root_of_possible_digests: Math.sqrt(POSSIBLE_DIGESTS),
        },
      };
    },
  });
}
