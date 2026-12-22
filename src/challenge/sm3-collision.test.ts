import type { StudentGame, StudentOutcome } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/sm3-collision.json';
import { expectedHashes } from '../collision-search';
import { bytesToHex, computeHex } from '../hashes';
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
  createSm3CollisionChallenge,
  evaluateCollision,
  explainCollision,
  tallySearch,
  truncatedSm3,
  type CollisionAnswer,
} from './sm3-collision';

type Game = StudentGame<CollisionAnswer>;
type Info = { label: Uint8Array; budget: number };

const hexBytes = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));

/** All digests in the fixture were computed with the OpenSSL command line. */
const { search } = fixture;
const LABEL = hexBytes(search.label_hex);
const FIRST_MATCH = search.first_match;
const PAIR: readonly [Uint8Array, Uint8Array] = [hexBytes(FIRST_MATCH.input_a_hex), hexBytes(FIRST_MATCH.input_b_hex)];

/** The input rule of the fixture: the label, then a counter as 4 bytes. */
const numbered = (label: Uint8Array, counter: number): Uint8Array =>
  Uint8Array.of(...label, counter >>> 24, (counter >>> 16) & 0xff, (counter >>> 8) & 0xff, counter & 0xff);
const batch = (label: Uint8Array, start: number, size: number): Uint8Array[] =>
  Array.from({ length: size }, (_, index) => numbered(label, start + index));

const fixtureGame = (): Game => createSm3CollisionChallenge({ label: LABEL });
const info = async (game: Game): Promise<Info> => await game.oracles.info([]) as unknown as Info;
const hash = async (game: Game, inputs: readonly Uint8Array[]): Promise<Uint8Array[]> =>
  await game.oracles.hash(inputs) as unknown as Uint8Array[];
const finish = async (game: Game, answer: unknown): Promise<StudentOutcome> =>
  await game.finish(game.parseResult(answer));

/** The worked solution, or the control that remembers only its first input. */
async function searchFor(game: Game, remember: 'every input' | 'the first input'): Promise<[Uint8Array, Uint8Array]> {
  const { label, budget } = await info(game);
  const seen = new Map<string, Uint8Array>();
  for (let start = 0; start < budget; start += 500) {
    const inputs = batch(label, start, 500);
    const truncated = await hash(game, inputs);
    for (const [index, input] of inputs.entries()) {
      const key = bytesToHex(truncated[index]!);
      const earlier = seen.get(key);
      if (earlier) return [earlier, input];
      if (remember === 'every input' || seen.size === 0) seen.set(key, input);
    }
  }
  return [numbered(label, 0), numbered(label, 1)];
}

// A few tests hash 20,000 inputs or more. On a busy machine that can take longer than the
// default 5 seconds, so the whole file gets a wider limit.
describe('SM3 collision Challenge', { timeout: 60_000 }, () => {
  it('pins the width, the budget, the limits and what info() discloses', async () => {
    expect(TRUNCATED_BITS).toBe(24);
    expect(HASH_BUDGET).toBe(20_000);
    expect(MAX_INPUTS_PER_CALL).toBe(1_000);
    expect(MAX_HASH_CALLS).toBe(200);
    expect(MAX_INPUT_BYTES).toBe(32);
    expect(LABEL_BYTES).toBe(8);
    expect(INFO_LIMIT).toBe(8);
    expect(POSSIBLE_DIGESTS).toBe(16_777_216);
    expect(BIRTHDAY_EXPECTATION).toBe(fixture.odds.birthday_expectation);
    expect(BIRTHDAY_SEARCH_LOSES_ONE_GAME_IN).toBe(fixture.odds.birthday_search_loses_one_game_in);
    expect(ONE_FIXED_INPUT_WINS_ONE_GAME_IN).toBe(fixture.odds.one_fixed_input_wins_one_game_in);
    expect([search.truncated_bits, search.budget]).toEqual([TRUNCATED_BITS, HASH_BUDGET]);

    const game = fixtureGame();
    expect(await info(game)).toEqual({ label: LABEL, budget: 20_000 });
    expect(await info(game)).toEqual({ label: LABEL, budget: 20_000 });
    expect(Object.keys(game.oracles)).toEqual(['info', 'hash']);
  });

  it('gives the first 24 bits of the published and the OpenSSL digests', async () => {
    for (const { message_hex, digest_hex } of fixture.published_examples) {
      expect(computeHex('sm3', hexBytes(message_hex))).toBe(digest_hex);
      expect(bytesToHex(truncatedSm3(hexBytes(message_hex)))).toBe(digest_hex.slice(0, 6));
    }
    const game = fixtureGame();
    const truncated = await hash(game, batch(LABEL, 0, search.first_truncated_digests_hex.length));
    expect(truncated.map(bytesToHex)).toEqual(search.first_truncated_digests_hex);
    expect(truncated.every((value) => value instanceof Uint8Array && value.length === 3)).toBe(true);
  });

  it('finds the first match where OpenSSL found it', async () => {
    const game = fixtureGame();
    const answer = await searchFor(game, 'every input');
    expect(answer.map(bytesToHex)).toEqual([FIRST_MATCH.input_a_hex, FIRST_MATCH.input_b_hex]);
    const outcome = await finish(game, answer);
    expect(outcome.won).toBe(true);
    expect(outcome.record).toMatchObject({
      first_match_at_hash: FIRST_MATCH.hash_number,
      truncated_digest_a: FIRST_MATCH.truncated_digest_hex,
      truncated_digest_b: FIRST_MATCH.truncated_digest_hex,
      full_digest_a: FIRST_MATCH.digest_a_hex,
      full_digest_b: FIRST_MATCH.digest_b_hex,
      full_digests_differ: true,
    });
  });

  it('is won by a birthday search in fresh games', async () => {
    // Theory: 20,000 inputs contain no match in 1 game out of about 151,000.
    for (let number = 0; number < 3; number += 1) {
      const game = createSm3CollisionChallenge();
      const outcome = await finish(game, await searchFor(game, 'every input'));
      expect(outcome.won, outcome.detail).toBe(true);
    }
  });

  it('is lost by a search that compares only with one fixed input', async () => {
    expect(search.later_inputs_that_match_input_0).toBe(0);
    const game = fixtureGame();
    const outcome = await finish(game, await searchFor(game, 'the first input'));
    expect(outcome.won).toBe(false);
    expect(outcome.title).toBe('These two inputs do not match');
    // The same list did contain a match. The program did not look for it.
    expect(outcome.record).toMatchObject({ hashes_computed: 20_000, first_match_at_hash: FIRST_MATCH.hash_number });

    // A fresh game too. Theory: it is won 1 time in 839, and then it stops before the budget.
    const fresh = createSm3CollisionChallenge();
    const freshOutcome = await finish(fresh, await searchFor(fresh, 'the first input'));
    if (!freshOutcome.won) {
      expect(freshOutcome.title).toBe('These two inputs do not match');
      expect(freshOutcome.record).toMatchObject({ hashes_computed: 20_000 });
    }
  });

  it('draws a new random label for every game', async () => {
    const labels = await Promise.all(Array.from({ length: 50 }, async () => (await info(createSm3CollisionChallenge())).label));
    expect(labels.every((label) => label.length === LABEL_BYTES)).toBe(true);
    // Every one of the 8 bytes changes from game to game.
    for (let position = 0; position < LABEL_BYTES; position += 1) {
      expect(new Set(labels.map((label) => label[position])).size).toBeGreaterThan(20);
    }
  });

  it('needs the label, two different inputs, counted hashes and a match, each on its own', async () => {
    const [a, b] = PAIR;
    const conditions = async (game: Game, answer: readonly Uint8Array[]): Promise<unknown[]> => {
      const { won, record } = await finish(game, answer);
      const checks = record as Record<string, boolean>;
      return [won, checks.both_start_with_label, checks.inputs_differ, checks.both_were_hashed, checks.truncated_digests_match];
    };

    const good = fixtureGame();
    await hash(good, [a, b]);
    expect(await conditions(good, [a, b])).toEqual([true, true, true, true, true]);

    // A stored collision from another game, hashed again here, does not have this game's label.
    for (const label of [Uint8Array.of(...LABEL.slice(0, 7), LABEL[7]! ^ 1), Uint8Array.of(LABEL[0]! ^ 1, ...LABEL.slice(1))]) {
      const stored = createSm3CollisionChallenge({ label });
      await hash(stored, [a, b]);
      expect(await conditions(stored, [a, b])).toEqual([false, false, true, true, true]);
    }

    const same = fixtureGame();
    await hash(same, [a, b]);
    expect(await conditions(same, [a, a.slice()])).toEqual([false, true, false, true, true]);

    for (const hashedOnly of [[a], [b], [numbered(LABEL, 1)]]) {
      const uncounted = fixtureGame();
      await hash(uncounted, hashedOnly);
      expect(await conditions(uncounted, [a, b])).toEqual([false, true, true, false, true]);
    }

    const different = fixtureGame();
    await hash(different, [a, numbered(LABEL, 1)]);
    expect(await conditions(different, [a, numbered(LABEL, 1)])).toEqual([false, true, true, true, false]);
  });

  it('needs the label on both inputs, not only on one', async () => {
    const [a, b] = PAIR;
    const hashed = [a, b].map((input) => ({ input: bytesToHex(input), truncated: bytesToHex(truncatedSm3(input)) }));
    const check = (first: Uint8Array, second: Uint8Array) => evaluateCollision({ a: first, b: second }, LABEL, hashed);
    const other = Uint8Array.of(9, ...a.slice(1));
    expect(check(a, b)).toMatchObject({ bothLabelled: true, bothHashed: true, won: true });
    expect(check(other, b)).toMatchObject({ bothLabelled: false, bothHashed: false, won: false });
    expect(check(a, other)).toMatchObject({ bothLabelled: false, bothHashed: false, won: false });
    // The label must be at the start, not somewhere inside the input.
    expect(check(a, Uint8Array.of(0, ...LABEL))).toMatchObject({ bothLabelled: false });
    expect(check(a, LABEL.slice(0, 7))).toMatchObject({ bothLabelled: false });
    expect(check(a, LABEL)).toMatchObject({ bothLabelled: true });
  });

  it('needs all 24 bits to agree: 23 are not enough', () => {
    // With this label, the first 8,000 inputs hold pairs that differ in only the last bit (from
    // input 7,002 on) and in only the first bit (from input 3,373 on), by the OpenSSL digests.
    const inputs = batch(LABEL, 0, 8_000);
    const bits = inputs.map((input) => Number.parseInt(bytesToHex(truncatedSm3(input)), 16));
    for (const bit of [0, 23]) {
      const seen = new Map(bits.map((value, index) => [value, index]));
      const index = bits.findIndex((value) => seen.has(value ^ (1 << bit)));
      expect(index).toBeGreaterThanOrEqual(0);
      const pair = { a: inputs[index]!, b: inputs[seen.get(bits[index]! ^ (1 << bit))!]! };
      const hashed = [pair.a, pair.b].map((input) => ({ input: bytesToHex(input), truncated: '' }));
      expect(evaluateCollision(pair, LABEL, hashed)).toMatchObject({
        bothLabelled: true, different: true, bothHashed: true, match: false, won: false,
      });
    }
  });

  it('explains the first condition that failed, and the work, in plain words', async () => {
    const [a, b] = PAIR;
    const expectation = 'The birthday expectation is 5,134 hashes.';
    const play = async (hashed: readonly Uint8Array[], answer: readonly Uint8Array[], label = LABEL): Promise<[string, string]> => {
      const game = createSm3CollisionChallenge({ label });
      if (hashed.length > 0) await hash(game, hashed);
      const { title, detail } = await finish(game, answer);
      return [title, detail];
    };
    const other = numbered(LABEL, 1);

    expect(await play([a, other, b], [a, b])).toEqual([
      'Collision found',
      `Both truncated digests are 64ec59. The two full digests are still different. In this game, oracle.hash computed 3 hashes, and the first match came at hash number 3. ${expectation}`,
    ]);
    const wrongLabel = Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8);
    expect(await play([a, b], [a, b], wrongLabel)).toEqual([
      'An input does not start with the label',
      `Input A and input B do not start with this game’s label. Both inputs must start with the 8 bytes in oracle.info()["label"]. In this game, oracle.hash computed 2 hashes, and the first match came at hash number 2. ${expectation}`,
    ]);
    expect((await play([a], [a, wrongLabel]))[1]).toMatch(/^Input B does not start with this game’s label\./);
    expect((await play([a], [wrongLabel, a]))[1]).toMatch(/^Input A does not start with this game’s label\./);
    expect(await play([a, b], [a, a])).toEqual([
      'You returned the same input twice',
      `A collision needs two different inputs. In this game, oracle.hash computed 2 hashes, and the first match came at hash number 2. ${expectation}`,
    ]);
    expect(await play([a], [a, b])).toEqual([
      'You returned an input that you did not hash',
      `Input B does not appear in any list that you sent to oracle.hash in this game. Hash both inputs before you return them. In this game, oracle.hash computed 1 hash, and no two different inputs got the same truncated digest. ${expectation}`,
    ]);
    expect((await play([], [a, b]))[1]).toMatch(/^Input A and input B do not appear .* In this game, oracle.hash computed 0 hashes, and no two different inputs got the same truncated digest\. /);
    expect(await play([a, other], [a, other])).toEqual([
      'These two inputs do not match',
      `The truncated digest of input A is 64ec59, and that of input B is 3caaf1. In this game, oracle.hash computed 2 hashes, and no two different inputs got the same truncated digest. ${expectation}`,
    ]);
    // The lesson of the control: a match was there, but the program compared the wrong pairs.
    expect(await play([other, a, b], [other, b])).toEqual([
      'These two inputs do not match',
      `The truncated digest of input A is 3caaf1, and that of input B is 64ec59. In this game, oracle.hash computed 3 hashes. Two of your inputs do match: hash number 2 and hash number 3. ${expectation}`,
    ]);

    // The page says that the full digests differ only when they do.
    const hashed = [a, b].map((input) => ({ input: bytesToHex(input), truncated: FIRST_MATCH.truncated_digest_hex }));
    const result = evaluateCollision({ a, b }, LABEL, hashed);
    expect(result.fullDigestsDiffer).toBe(true);
    expect(evaluateCollision({ a, b: a }, LABEL, hashed).fullDigestsDiffer).toBe(false);
    expect(explainCollision({ ...result, fullDigestsDiffer: false }, tallySearch(hashed)).detail).not.toContain('full digests');
  });

  it('counts every input, and hashing one input twice is no match', async () => {
    const [a, b] = PAIR;
    const other = numbered(LABEL, 1);
    const game = fixtureGame();
    await hash(game, [a, a, other]);
    await hash(game, [a, b]);
    const { record } = await finish(game, [a, b]);
    expect(record).toMatchObject({ hashes_computed: 5, first_match_at_hash: 5 });

    const repeated = [{ input: 'aa', truncated: '01' }, { input: 'aa', truncated: '01' }];
    expect(tallySearch(repeated)).toEqual({ hashes: 2, firstMatch: null });
    expect(tallySearch([...repeated, { input: 'bb', truncated: '01' }, { input: 'cc', truncated: '01' }]))
      .toEqual({ hashes: 4, firstMatch: { earlier: 1, later: 3 } });
    expect(tallySearch([])).toEqual({ hashes: 0, firstMatch: null });
  });

  it('stops the game on a wrong answer, a wrong list, extra calls or too many hashes', async () => {
    const [a, b] = PAIR;
    const refuses = async (use: (game: Game) => Promise<unknown>, says: RegExp): Promise<void> => {
      const game = fixtureGame();
      await expect(use(game)).rejects.toThrow(says);
    };
    for (const [answer, says] of [
      [7, /must return two inputs, for example return input_a, input_b, but it returned a number/],
      [a, /but it returned one bytes value/],
      ['text', /but it returned text/],
      [{ a, b }, /but it returned a dictionary/],
      [true, /but it returned True or False/],
      [[a], /but it returned 1 value\./],
      [[a, b, a], /but it returned 3 values/],
      [[a, 'text'], /Input B must be bytes, but it is text/],
      [[[1, 2], b], /Input A must be bytes, but it is a list/],
      [[null, b], /Input A must be bytes, but it is None/],
      [[a, new Uint8Array(33)], /Input B has 33 bytes\. An input may have at most 32 bytes/],
    ] as [unknown, RegExp][]) {
      await refuses(async (game) => finish(game, answer), says);
    }
    for (const [argument, says] of [
      [a, /needs a list of inputs, for example oracle\.hash\(\[input_a, input_b\]\), but it received one bytes value/],
      [5, /but it received a number/],
      [[], /needs at least one input/],
      [['text'], /Input number 1 in the list must be bytes, but it is text/],
      [[a, 3], /Input number 2 in the list must be bytes, but it is a number/],
      [[new Uint8Array(33)], /Input number 1 in the list has 33 bytes/],
      [batch(LABEL, 0, 1_001), /takes at most 1,000 inputs, but this list has 1,001/],
    ] as [never, RegExp][]) {
      await refuses(async (game) => game.oracles.hash(argument), says);
    }
    await refuses(async (game) => game.oracles.info('please'), /info\(\) with nothing between/);
    await refuses(async (game) => {
      for (let call = 0; call <= INFO_LIMIT; call += 1) await info(game);
    }, /at most 8 calls/);
    await refuses(async (game) => {
      for (let call = 0; call <= MAX_HASH_CALLS; call += 1) await hash(game, [numbered(LABEL, call)]);
    }, /One game allows 200 calls of oracle\.hash\. Put many inputs into one list, up to 1,000/);

    // Exactly the limits are allowed: 32 bytes, 1,000 inputs, 20,000 hashes, 200 calls. One more is too many.
    const full = fixtureGame();
    for (let start = 0; start < HASH_BUDGET; start += 1_000) await hash(full, batch(LABEL, start, 1_000));
    await expect(hash(full, [a])).rejects.toThrow(
      /Over budget: this game allows 20000 queries in total, and this call to oracle\.hash with 1 input brings your total to 20001/,
    );
    const calls = fixtureGame();
    for (let call = 0; call < MAX_HASH_CALLS; call += 1) await hash(calls, [new Uint8Array(32)]);
    expect((await finish(calls, [new Uint8Array(32), a])).won).toBe(false);
  });

  it('keeps a record of both inputs, every check and the work', async () => {
    const [a, b] = PAIR;
    const game = fixtureGame();
    await hash(game, [a, b, numbered(LABEL, 0)]);
    const { record, queries } = await finish(game, [a, b]);
    expect(record).toEqual({
      label: search.label_hex,
      input_a: FIRST_MATCH.input_a_hex,
      input_b: FIRST_MATCH.input_b_hex,
      truncated_digest_a: FIRST_MATCH.truncated_digest_hex,
      truncated_digest_b: FIRST_MATCH.truncated_digest_hex,
      full_digest_a: FIRST_MATCH.digest_a_hex,
      full_digest_b: FIRST_MATCH.digest_b_hex,
      both_start_with_label: true,
      inputs_differ: true,
      both_were_hashed: true,
      truncated_digests_match: true,
      full_digests_differ: true,
      hashes_computed: 3,
      first_match_at_hash: 2,
      birthday_expectation: fixture.odds.birthday_expectation,
      square_root_of_possible_digests: fixture.odds.square_root,
    });
    expect(queries).toHaveLength(1);
    expect(BIRTHDAY_EXPECTATION).toBe(Math.round(expectedHashes(TRUNCATED_BITS)));
  });
});
